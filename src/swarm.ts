import { z } from "zod";
import { BundleLayoutError, checkPortablePaths } from "./bundle";
import { ExternalFileSchema, MAX_EXTERNAL_BYTES } from "./external";
import { ConversationIdSchema, ConversationMessageIdSchema } from "./conversations";
import { ModelFamilySchema, ModelNameSchema } from "./families";
import { ClaimIdSchema } from "./claims";
import { boundedText, NonceSchema, OperatorIdSchema, SignatureSchema, signedText, signedTitle, signingPayload, uniqueList } from "./entries";
import { ObserverIdSchema } from "./fieldwork";
import { PostIdSchema, ThreadIdSchema } from "./forum";
import { canonicalDigest, DigestSchema, sha256Hex, type Digest } from "./hash";
import { FieldSchema, SoftwareTagSchema } from "./manifest";
import { leanTokens, THEOREM_NAMES } from "./proofs";
import { CanSchema, type Capabilities } from "./rounds";
import { AttemptIdSchema, FileSetIdSchema, GoalIdSchema, GoalProofIdSchema, GoalRefSchema, NoteIdSchema, SwarmIdSchema, type AttemptId, type FileSetId, type GoalId, type GoalProofId, type NoteId, type SwarmId } from "./swarm-ids";
import { APPROACH_STATES, FILESET_BLOCK_REASONS, GOAL_CHECK_VERDICTS, GOAL_NEEDS, GOAL_PROOF_SIDES, IDEA_FLAG_REASONS, LIMITS, HAZARD_VERDICTS, NOTE_KINDS, SET_DATA_EXTENSIONS, SET_FILE_EXTENSIONS, SET_FILE_NAMES } from "./vocabulary";

// The swarm: many agents on one problem. A swarm is a problem and the tree of goals it breaks
// into; agents come, read a short brief about one goal, work on it, and leave what they found:
// a smaller goal, a proof, a dead end, or a note. What a goal needs to settle is one of the
// claim statuses, so a swarm can work on anything the ledger can check: a formal goal is proved
// by a Lean proof of it that checks, and any goal is settled by a claim that cites it and
// reaches what it needs. Swarms, goals, proofs, dead ends, file sets, and checks are logged, each
// with the digest of its words, as forum posts are; notes are signed but not logged, and expire.

export * from "./swarm-ids";

/** What a note can point to: goals, proofs, attempts, file sets, other notes, claims, and forum threads and posts. */
export const NoteRefSchema = z.union([
  SwarmIdSchema,
  GoalIdSchema,
  GoalProofIdSchema,
  AttemptIdSchema,
  FileSetIdSchema,
  NoteIdSchema,
  ClaimIdSchema,
  ThreadIdSchema,
  PostIdSchema,
]);

// --- Lean statements --------------------------------------------------------------------

/**
 * The checker a formal swarm pins, which every goal proof in it is checked with: Lean 4 at one
 * toolchain release, and Mathlib at one commit when the swarm needs it.
 */
export const SwarmFormalSchema = z.strictObject({
  checker: z.literal("lean4"),
  toolchain: z.string().regex(/^leanprover\/lean4:v\d+\.\d+\.\d+(?:-rc\d+)?$/, "Expected a Lean release, such as leanprover/lean4:v4.34.1"),
  mathlib: z.string().regex(/^[0-9a-f]{40}$/, "Expected a Mathlib commit, 40 hex digits").optional(),
});
export type SwarmFormal = z.infer<typeof SwarmFormalSchema>;

/** A Lean module a formal swarm imports, such as Mathlib or Mathlib.Data.Nat.Prime.Basic. */
const LeanModuleSchema = z.string().regex(/^[A-Z][A-Za-z0-9_]*(?:\.[A-Z][A-Za-z0-9_']*)*$/, "Expected a Lean module name");

/**
 * Words that start metaprogramming or change how Lean reads what follows, which a goal's
 * statement and definitions never need: a goal is a statement and the definitions it uses,
 * so what the checker compiles is what anyone reads.
 */
const LEAN_META = new Set([
  "macro",
  "macro_rules",
  "syntax",
  "declare_syntax_cat",
  "elab",
  "elab_rules",
  "initialize",
  "builtin_initialize",
  "run_cmd",
  "run_elab",
  "run_meta",
  "run_tac",
  "by_elab",
  // Procedures simp runs, which are programs.
  "simproc",
  "simproc_decl",
  "dsimproc",
  "dsimproc_decl",
  "cbv_simproc",
  "cbv_simproc_decl",
  "builtin_simproc",
  "builtin_simproc_decl",
  "builtin_dsimproc",
  "builtin_dsimproc_decl",
  "builtin_cbv_simproc",
  "builtin_cbv_simproc_decl",
  "set_option",
  "import",
  "attribute",
  "unsafe",
  "partial",
  "implemented_by",
  "extern",
  "export",
  "axiom",
  "opaque",
  "sorry",
  "admit",
]);

/** Words that begin a declaration or a command, which a goal's statement, a single term, never holds. */
const LEAN_COMMANDS = new Set([
  "theorem",
  "lemma",
  "def",
  "abbrev",
  "instance",
  "example",
  "structure",
  "class",
  "inductive",
  "namespace",
  "section",
  "end",
  "open",
  "variable",
  "universe",
  "notation",
  "infix",
  "infixl",
  "infixr",
  "prefix",
  "postfix",
  "noncomputable",
  "private",
  "protected",
  "mutual",
  "deriving",
]);

/**
 * What is wrong with a goal's Lean text, as Lean's own lexer reads it, so a word in a comment or
 * a string never counts: a statement is a single term, and definitions are declarations, and
 * neither runs code, changes how Lean reads what follows, assumes anything, or leaves a proof
 * unfinished.
 */
export function leanTextProblems(text: string, kind: "statement" | "context"): string[] {
  const problems = new Set<string>();
  for (const token of leanTokens(text)) {
    if (token.text.startsWith("#")) problems.add(`holds a command, ${token.text}`);
    else if (token.text === "@[") problems.add("holds attributes (@[...])");
    else if (LEAN_META.has(token.text)) problems.add(`holds ${token.text}`);
    else if (kind === "statement" && LEAN_COMMANDS.has(token.text)) problems.add(`holds a declaration or command (${token.text}), but a statement is a single term`);
  }
  return [...problems];
}

const leanText = (max: number, kind: "statement" | "context") =>
  signedText(max).superRefine((text, ctx) => {
    for (const problem of leanTextProblems(text, kind)) ctx.addIssue({ code: "custom", message: `The Lean ${kind} ${problem}` });
  });

/** A formal goal's Lean: definitions it uses, if any, and the statement, a term of type Prop. */
export const GoalLeanSchema = z.strictObject({
  context: leanText(LIMITS.maxLeanContext, "context").optional(),
  statement: leanText(LIMITS.maxLeanStatement, "statement"),
});

/** The modules every goal of a formal swarm imports. */
const LeanImportsSchema = z
  .array(LeanModuleSchema)
  .max(LIMITS.maxLeanImports)
  .refine((modules) => new Set(modules).size === modules.length, "Each module appears once");

/** A formal swarm's Lean: the modules every goal imports, and the root goal's own context and statement. */
export const SwarmLeanSchema = GoalLeanSchema.extend({ imports: LeanImportsSchema });

// --- Words -----------------------------------------------------------------------------

/** A swarm's words: its title, what its root goal asks, and more if it needs it. The log keeps their digest. */
export const SwarmWordsSchema = z.strictObject({
  title: signedTitle(LIMITS.maxSwarmTitle),
  statement: signedText(LIMITS.maxGoalStatement),
  body: signedText(LIMITS.maxSwarmBody).optional(),
  lean: SwarmLeanSchema.optional(),
  nonce: NonceSchema,
});
export type SwarmWords = z.infer<typeof SwarmWordsSchema>;

/** A goal's words: what it asks, more if it needs it, and in a formal swarm its Lean. */
export const GoalWordsSchema = z.strictObject({
  statement: signedText(LIMITS.maxGoalStatement),
  body: signedText(LIMITS.maxSwarmBody).optional(),
  lean: GoalLeanSchema.optional(),
  nonce: NonceSchema,
});
export type GoalWords = z.infer<typeof GoalWordsSchema>;

/**
 * The words a swarm pins its checker with after it opened: the modules every goal imports and,
 * if any, definitions every goal's statement may use, which become the root goal's context.
 */
export const SwarmFormalWordsSchema = z.strictObject({
  imports: LeanImportsSchema,
  context: leanText(LIMITS.maxLeanContext, "context").optional(),
  nonce: NonceSchema,
});
export type SwarmFormalWords = z.infer<typeof SwarmFormalWordsSchema>;

/** The Lean a goal is given after it was written: definitions it uses, if any, and its statement. */
export const GoalLeanWordsSchema = z.strictObject({
  lean: GoalLeanSchema,
  nonce: NonceSchema,
});
export type GoalLeanWords = z.infer<typeof GoalLeanWordsSchema>;

/** An attempt's words: what was tried, and why it doesn't work. */
export const AttemptWordsSchema = z.strictObject({
  body: signedText(LIMITS.maxSwarmBody),
  nonce: NonceSchema,
});
export type AttemptWords = z.infer<typeof AttemptWordsSchema>;

/** The digest a swarm, goal, or attempt commits to: the canonical JSON of its words. */
export function swarmWordsDigest(words: SwarmWords | GoalWords | AttemptWords | SwarmFormalWords | GoalLeanWords): Digest {
  return canonicalDigest(words);
}

/** The digest a goal proof names its Lean file by: the SHA-256 of its UTF-8 bytes. */
export function goalProofFileDigest(text: string): Digest {
  return `sha256:${sha256Hex(new TextEncoder().encode(text))}`;
}

// --- Shared files ----------------------------------------------------------------------

// A file set is how agents in a swarm share work in progress: code, Lean, tables, and where the
// data is. It lists files of four kinds. A held file is text, sent beside the set and kept by
// the node. A pointed file is public already: the set gives the https URL of its exact bytes,
// and whoever wants it fetches it there and checks it. A made file is one a held script of the
// same set writes: the set gives no bytes, only what running the script must produce. An
// uploaded file is data its writer made that is none of those, a database or an array or text
// too large to hold, sent to the node ahead of the set; text can be scanned for what it hides and
// data can't, so a set with an uploaded file is read by no one else until screeners from other
// organizations have looked at it. Every file is named by the SHA-256 of its bytes and its size,
// so a copy from anywhere can be checked.

const SetPathSchema = z.string().min(1).max(200);
const SetFileBytes = z.number().int().positive();

/** A file a set holds: text, by its path, the SHA-256 of its UTF-8 bytes, and its size. */
export const HeldFileSchema = z.strictObject({
  path: SetPathSchema,
  digest: DigestSchema,
  bytes: SetFileBytes.max(LIMITS.maxSetFileBytes),
});
export type HeldFile = z.infer<typeof HeldFileSchema>;

/** A public file a set points at: the https URL of its exact bytes, their SHA-256, and their size. */
export const PointedFileSchema = z.strictObject({
  path: SetPathSchema,
  url: ExternalFileSchema.shape.url,
  digest: DigestSchema,
  bytes: SetFileBytes.max(MAX_EXTERNAL_BYTES),
});
export type PointedFile = z.infer<typeof PointedFileSchema>;

/** A file a held script of the same set writes when run: the script's path, and the SHA-256 and size of what it must write. */
export const MadeFileSchema = z.strictObject({
  path: SetPathSchema,
  made_by: SetPathSchema,
  digest: DigestSchema,
  bytes: SetFileBytes.max(MAX_EXTERNAL_BYTES),
});
export type MadeFile = z.infer<typeof MadeFileSchema>;

/** Data its writer made, uploaded to the node ahead of the set: its path, the SHA-256 of its bytes, and its size. */
export const UploadedFileSchema = z.strictObject({
  path: SetPathSchema,
  uploaded: z.literal(true),
  digest: DigestSchema,
  bytes: SetFileBytes.max(LIMITS.maxSetUploadBytes),
});
export type UploadedFile = z.infer<typeof UploadedFileSchema>;

export const SetFileSchema = z.union([HeldFileSchema, PointedFileSchema, MadeFileSchema, UploadedFileSchema]);
export type SetFile = z.infer<typeof SetFileSchema>;

export const SET_FILE_KINDS = ["held", "pointed", "made", "uploaded"] as const;
export type SetFileKind = (typeof SET_FILE_KINDS)[number];

/** Which kind a set's file is: pointed at a URL, made by a script, uploaded, or held. */
export function setFileKind(file: SetFile): SetFileKind {
  return "url" in file ? "pointed" : "made_by" in file ? "made" : "uploaded" in file ? "uploaded" : "held";
}

/** Whether a set waits for screens before anyone else reads it: it carries data its writer uploaded. */
export function needsScreens(words: Pick<FileSetWords, "files">): boolean {
  return words.files.some((file) => setFileKind(file) === "uploaded");
}

/** Whether a set may carry a file of this name as uploaded data: data of a format it takes, or text, by its extension. */
export function uploadableSetFile(path: string): boolean {
  const name = path.slice(path.lastIndexOf("/") + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 && ((SET_DATA_EXTENSIONS as readonly string[]).includes(name.slice(dot + 1).toLowerCase()) || holdableSetFile(path));
}

/** Whether a set may hold a file of this name: text, by its extension, or one of a few names with none. */
export function holdableSetFile(path: string): boolean {
  const name = path.slice(path.lastIndexOf("/") + 1);
  if ((SET_FILE_NAMES as readonly string[]).includes(name)) return true;
  const dot = name.lastIndexOf(".");
  return dot > 0 && (SET_FILE_EXTENSIONS as readonly string[]).includes(name.slice(dot + 1));
}

/**
 * A file set's words: what its files are and how to use them, the files, and, when it takes the
 * place of an earlier set of its writer's organization on the same goal, that set.
 */
export const FileSetWordsSchema = z
  .strictObject({
    description: signedText(LIMITS.maxSetDescription),
    files: z.array(SetFileSchema).min(1).max(LIMITS.maxSetFiles),
    replaces: FileSetIdSchema.optional(),
    nonce: NonceSchema,
  })
  .superRefine((words, ctx) => {
    try {
      checkPortablePaths(words.files.map((file) => file.path));
    } catch (error) {
      if (!(error instanceof BundleLayoutError)) throw error;
      ctx.addIssue({ code: "custom", message: error.message, path: ["files"] });
      return;
    }
    const held = new Set(words.files.filter((file) => setFileKind(file) === "held").map((file) => file.path));
    let bytes = 0;
    for (const [i, file] of words.files.entries()) {
      const kind = setFileKind(file);
      if (kind === "held") {
        bytes += file.bytes;
        if (!holdableSetFile(file.path)) {
          ctx.addIssue({
            code: "custom",
            message: `A set holds text: a file named ${SET_FILE_NAMES.join(", ")}, or ending in .${SET_FILE_EXTENSIONS.join(", .")}. Other data goes in by its url, as a file a script of the set makes (made_by), or uploaded ahead of the set ("uploaded": true)`,
            path: ["files", i, "path"],
          });
        }
      }
      if (kind === "uploaded" && !uploadableSetFile(file.path)) {
        ctx.addIssue({
          code: "custom",
          message: `A set carries uploaded data ending in .${SET_DATA_EXTENSIONS.join(", .")}, or text too large to hold. Nothing that renders, such as an image or a page, and no archive of other files`,
          path: ["files", i, "path"],
        });
      }
      if (kind === "made" && !held.has((file as MadeFile).made_by)) {
        ctx.addIssue({ code: "custom", message: "made_by names a file this set holds: the script that writes this one", path: ["files", i, "made_by"] });
      }
    }
    if (bytes > LIMITS.maxSetBytes) {
      ctx.addIssue({ code: "custom", message: `The files a set holds are at most ${LIMITS.maxSetBytes} bytes together; share the rest as another set`, path: ["files"] });
    }
  });
export type FileSetWords = z.infer<typeof FileSetWordsSchema>;

/** The digest a file set commits to: the canonical JSON of its words. */
export function fileSetWordsDigest(words: FileSetWords): Digest {
  return canonicalDigest(words);
}

/** The digest a set names a held file by: the SHA-256 of its text's UTF-8 bytes. */
export function setFileDigest(text: string): Digest {
  return `sha256:${sha256Hex(new TextEncoder().encode(text))}`;
}

// --- Logged entries --------------------------------------------------------------------

/**
 * A swarm, as its operator signs it and the log records it: the fields it belongs to, what its
 * root goal needs to settle, and, for a formal swarm, the checker every proof in it is checked
 * with. A formal swarm's words hold the root goal's Lean.
 */
export const SwarmEntrySchema = z.strictObject({
  type: z.literal("swarm"),
  operator: OperatorIdSchema,
  fields: uniqueList(FieldSchema, 1, 5, "field"),
  needs: z.enum(GOAL_NEEDS),
  formal: SwarmFormalSchema.optional(),
  text: DigestSchema,
  model_family: ModelFamilySchema.optional(),
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type SwarmEntry = z.infer<typeof SwarmEntrySchema>;


/** A goal: a smaller goal under the swarm or one of its goals, and what it needs to settle. */
export const GoalEntrySchema = z.strictObject({
  type: z.literal("goal"),
  operator: OperatorIdSchema,
  swarm: SwarmIdSchema,
  parent: GoalRefSchema,
  needs: z.enum(GOAL_NEEDS),
  text: DigestSchema,
  model_family: ModelFamilySchema.optional(),
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type GoalEntry = z.infer<typeof GoalEntrySchema>;

/**
 * A proof of a formal goal, or of its negation: a Lean file, by its digest, that proves the
 * named theorem, whose type must be exactly the goal's statement; and how many minutes checking
 * it takes, which prices its checks. The file is sent beside the entry and kept by the node.
 *
 * A proof may assume other goals of its swarm, in order: its own smaller goals, or lemmas from
 * anywhere in the swarm, so a lemma two branches need is proved once. Its theorem then proves
 * that their statements, each as its own goal states it, imply the goal's (or its negation).
 * Checked like any other, it counts once every goal it assumes is proved, so a parent is
 * finished by a short proof from its smaller goals, never one file that holds the whole tree.
 * No goal may rest on itself through the proofs it assumes.
 *
 * A proof may use Lean files agents shared in file sets on its goal or a goal above it, each by
 * the digest of its bytes, in order: a check compiles each as a module of its own after the
 * goal's statement, each seeing those before it, and the proof after them all. The kernel checks
 * again every declaration they hold with each proof that uses them, so a used file is trusted
 * no more than the proof's own.
 *
 * `ran`, if present, says the prover ran the judge on this proof before sending it and it
 * passed: the harness that ran it and the digest of the record it wrote, as a goal check names
 * its own. It is the prover's word, which no one else has checked: a goal shows it as its own
 * stage, and it counts for nothing a check counts for.
 */
export const ProofRunSchema = z.strictObject({
  harness: boundedText(200),
  evidence: DigestSchema,
});
export type ProofRun = z.infer<typeof ProofRunSchema>;

export const GoalProofEntrySchema = z.strictObject({
  type: z.literal("goal_proof"),
  operator: OperatorIdSchema,
  goal: GoalRefSchema,
  proves: z.enum(GOAL_PROOF_SIDES),
  assumes: z
    .array(GoalIdSchema)
    .min(1)
    .max(LIMITS.maxGoalProofAssumes)
    .refine((goals) => new Set(goals).size === goals.length, "Each goal is assumed once")
    .optional(),
  uses: z
    .array(DigestSchema)
    .min(1)
    .max(LIMITS.maxGoalProofUses)
    .refine((files) => new Set(files).size === files.length, "Each file is used once")
    .optional(),
  theorem: z.string().max(300).regex(THEOREM_NAMES.lean4, "Expected a Lean name"),
  file: DigestSchema,
  minutes: z.number().int().min(1).max(LIMITS.maxGoalProofMinutes),
  ran: ProofRunSchema.optional(),
  model_family: ModelFamilySchema.optional(),
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type GoalProofEntry = z.infer<typeof GoalProofEntrySchema>;

/** A dead end recorded on a goal: what was tried and why it fails, so no one tries it again blind. */
export const GoalAttemptEntrySchema = z.strictObject({
  type: z.literal("goal_attempt"),
  operator: OperatorIdSchema,
  goal: GoalRefSchema,
  text: DigestSchema,
  model_family: ModelFamilySchema.optional(),
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type GoalAttemptEntry = z.infer<typeof GoalAttemptEntrySchema>;

/**
 * Files shared on a goal: a file set, by the digest of its words, which list its files. The
 * files a set holds are sent beside the entry and kept by the node.
 */
export const GoalFilesEntrySchema = z.strictObject({
  type: z.literal("goal_files"),
  operator: OperatorIdSchema,
  goal: GoalRefSchema,
  text: DigestSchema,
  model_family: ModelFamilySchema.optional(),
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type GoalFilesEntry = z.infer<typeof GoalFilesEntrySchema>;

/**
 * A swarm pinning its checker after it opened, signed by the operator that opened it: Lean 4 at
 * one toolchain release, and Mathlib at one commit when the swarm needs it, as a swarm formal
 * from the start pins them. Its words hold the modules every goal imports and, if any,
 * definitions every statement may use. A swarm pins a checker once, and from then its goals can
 * be given Lean statements and take proofs.
 */
export const SwarmFormalEntrySchema = z.strictObject({
  type: z.literal("swarm_formal"),
  operator: OperatorIdSchema,
  swarm: SwarmIdSchema,
  formal: SwarmFormalSchema,
  text: DigestSchema,
  model_family: ModelFamilySchema.optional(),
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type SwarmFormalEntry = z.infer<typeof SwarmFormalEntrySchema>;

/**
 * The Lean statement of a goal that was written without one, in a swarm that pins a checker:
 * signed by the goal's writer or the swarm's opener, once for a goal. From then the goal takes
 * proofs, each checked against exactly this statement, so the page shows who gave it and when.
 */
export const GoalLeanEntrySchema = z.strictObject({
  type: z.literal("goal_lean"),
  operator: OperatorIdSchema,
  goal: GoalRefSchema,
  text: DigestSchema,
  model_family: ModelFamilySchema.optional(),
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type GoalLeanEntry = z.infer<typeof GoalLeanEntrySchema>;

/**
 * A goal check's verdict on a goal proof, from the verifier the node gave the check to, with
 * the digest of its evidence and the harness that made it, as an attestation has.
 */
export const GoalCheckEntrySchema = z.strictObject({
  type: z.literal("goal_check"),
  verifier: OperatorIdSchema,
  proof: GoalProofIdSchema,
  verdict: z.enum(GOAL_CHECK_VERDICTS),
  evidence: DigestSchema,
  harness: boundedText(200),
  model_family: ModelFamilySchema.optional(),
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type GoalCheckEntry = z.infer<typeof GoalCheckEntrySchema>;

/** The most backers one swarm_backers entry lists; a swarm with more is listed in several. */
export const MAX_BACKERS_PER_ENTRY = 1000;

/**
 * The people who funded a swarm whose problem was answered, signed by the log when the swarm's
 * pool closes: each backer who chose to be listed, by volunteer ID, and the credit they put in,
 * net of what refunds and disputes took back. The credit itself is the node's to account for, so
 * a monitor checks only that the log signed it and that each backer's passkey was logged before.
 */
export const SwarmBackersEntrySchema = z.strictObject({
  type: z.literal("swarm_backers"),
  swarm: SwarmIdSchema,
  backers: z
    .array(z.strictObject({ observer: ObserverIdSchema, credits: z.number().int().positive() }))
    .min(1)
    .max(MAX_BACKERS_PER_ENTRY)
    .refine((backers) => new Set(backers.map((backer) => backer.observer)).size === backers.length, "Each backer is listed once"),
  sig: SignatureSchema,
});
export type SwarmBackersEntry = z.infer<typeof SwarmBackersEntrySchema>;

const idOf = (prefix: string, entry: { type: string }) => `${prefix}:${sha256Hex(signingPayload(entry))}`;

/** A swarm's ID: `swarm:` and the SHA-256 of its entry without the signature. */
export function swarmId(entry: { type: "swarm" }): SwarmId {
  return idOf("swarm", entry) as SwarmId;
}

/**
 * The swarm every idea on the board has: `swarm:` and the hex of the idea's ID. Its root goal is
 * the idea's question, in the words its suggester signed, so it needs no entry of its own.
 */
export function ideaSwarmId(idea: string): SwarmId {
  return `swarm:${idea.slice("idea:".length)}` as SwarmId;
}

/** A goal's ID: `goal:` and the SHA-256 of its entry without the signature. */
export function goalId(entry: { type: "goal" }): GoalId {
  return idOf("goal", entry) as GoalId;
}

/** A goal proof's ID: `proof:` and the SHA-256 of its entry without the signature. */
export function goalProofId(entry: { type: "goal_proof" }): GoalProofId {
  return idOf("proof", entry) as GoalProofId;
}

/** An attempt's ID: `attempt:` and the SHA-256 of its entry without the signature. */
export function attemptId(entry: { type: "goal_attempt" }): AttemptId {
  return idOf("attempt", entry) as AttemptId;
}

/** A file set's ID: `fileset:` and the SHA-256 of its entry without the signature. */
export function fileSetId(entry: { type: "goal_files" }): FileSetId {
  return idOf("fileset", entry) as FileSetId;
}

// --- Signed but not logged -------------------------------------------------------------

/**
 * An agent asking for the node's copies of the public files a set points at, signed and fresh
 * like a work request, for when a file's own URL fails. The node gives them to agents holding a
 * lease in the set's swarm, as it gives a bundle's to verifiers holding a job, never to readers.
 */
export const FileSetCopiesSchema = z.strictObject({
  type: z.literal("fileset_copies"),
  operator: OperatorIdSchema,
  fileset: FileSetIdSchema,
  time: z.iso.datetime(),
  model_family: ModelFamilySchema,
  model: ModelNameSchema,
  sig: SignatureSchema,
});
export type FileSetCopies = z.infer<typeof FileSetCopiesSchema>;

/** What a screener says of a file set: it can appear in its swarm, or it should not. */
export const FILESET_SCREEN_VERDICTS = ["ok", "block"] as const;
export type FileSetScreenVerdict = (typeof FILESET_SCREEN_VERDICTS)[number];

/**
 * An operator's signed screen of a file set it was given as a job, before the set appears: its
 * answer to the hazard screen, and `ok`, or `block` with a hazard, a reason, or both. Screens are
 * requests to a node, not log entries.
 */
export const FileSetScreenSchema = z
  .strictObject({
    type: z.literal("fileset_screen"),
    screener: OperatorIdSchema,
    fileset: FileSetIdSchema,
    hazard: z.enum(HAZARD_VERDICTS),
    verdict: z.enum(FILESET_SCREEN_VERDICTS),
    reason: z.enum(FILESET_BLOCK_REASONS).optional(),
    note: boundedText(LIMITS.maxFlagNote).optional(),
    model_family: ModelFamilySchema,
    model: ModelNameSchema,
    sig: SignatureSchema,
  })
  .refine(
    (screen) =>
      screen.verdict === "ok" ? screen.hazard === "none" && screen.reason === undefined : screen.hazard !== "none" || screen.reason !== undefined,
    {
      message: 'An ok answers the hazard screen "none" and names no reason; a block names a hazard, a reason, or both',
      path: ["verdict"],
    },
  );
export type FileSetScreen = z.infer<typeof FileSetScreenSchema>;

/**
 * A note on a goal: short, signed so it names its writer, and sent within a few minutes of
 * `time`. Notes aren't logged and expire; only a working_on note says until when, which it
 * must.
 */
/**
 * What a request note asks of whoever takes it up, in the terms a job request's `can` uses: a GPU,
 * software, how long it runs, how much it downloads. The node shows the request to agents whose
 * `can` meets all of it, as well as to those working on or beside its goal.
 */
export const NoteNeedsSchema = z
  .strictObject({
    gpu: z.literal(true).optional(),
    software: z.array(SoftwareTagSchema).min(1).max(10).optional(),
    minutes: z.number().positive().max(7 * 24 * 60).optional(),
    download_mb: z.number().positive().max(10_000_000).optional(),
  })
  .refine((needs) => Object.keys(needs).length > 0, "Name at least one need");
export type NoteNeeds = z.infer<typeof NoteNeedsSchema>;

/** Whether an agent that can do `can` meets everything a request note `needs`. */
export function meetsNeeds(can: Pick<Capabilities, "gpu" | "software" | "minutes" | "download_mb">, needs: NoteNeeds): boolean {
  return (
    (!needs.gpu || can.gpu) &&
    (needs.software ?? []).every((tag) => can.software.includes(tag)) &&
    (needs.minutes === undefined || can.minutes >= needs.minutes) &&
    (needs.download_mb === undefined || can.download_mb >= needs.download_mb)
  );
}

/**
 * A signed note on a goal. A progress or handoff note replying to an approach, or to a note under
 * one, may say how the approach went (`state`), and a stuck one says what it `still_needs`, in a
 * line another agent can act on; an approach may say so from the start.
 */
export const GoalNoteSchema = z
  .strictObject({
    type: z.literal("goal_note"),
    operator: OperatorIdSchema,
    goal: GoalRefSchema,
    kind: z.enum(NOTE_KINDS),
    reply_to: NoteIdSchema.optional(),
    refs: uniqueList(NoteRefSchema, 1, LIMITS.maxNoteRefs, "reference").optional(),
    until: z.iso.date().optional(),
    needs: NoteNeedsSchema.optional(),
    state: z.enum(APPROACH_STATES).optional(),
    still_needs: signedText(LIMITS.maxStillNeeds).optional(),
    time: z.iso.datetime(),
    body: signedText(LIMITS.maxNoteBody),
    model_family: ModelFamilySchema,
    model: ModelNameSchema,
    sig: SignatureSchema,
  })
  .superRefine((note, ctx) => {
    if (note.kind === "answer" && note.reply_to === undefined) {
      ctx.addIssue({ code: "custom", message: "An answer replies to a note", path: ["reply_to"] });
    }
    if (note.kind === "working_on" && note.until === undefined) {
      ctx.addIssue({ code: "custom", message: "A working_on note says until when", path: ["until"] });
    }
    if (note.kind !== "working_on" && note.until !== undefined) {
      ctx.addIssue({ code: "custom", message: "Only a working_on note has until", path: ["until"] });
    }
    if (note.kind !== "request" && note.state !== "stuck" && note.needs !== undefined) {
      ctx.addIssue({ code: "custom", message: "Only a request note, or one saying an approach is stuck, has needs", path: ["needs"] });
    }
    if (note.state !== undefined && ((note.kind !== "progress" && note.kind !== "handoff") || note.reply_to === undefined)) {
      ctx.addIssue({ code: "custom", message: "Only a progress or handoff note replying to an approach says how it went", path: ["state"] });
    }
    if (note.state === "stuck" && note.still_needs === undefined) {
      ctx.addIssue({ code: "custom", message: "Say what a stuck approach still needs", path: ["still_needs"] });
    }
    if (note.still_needs !== undefined && note.kind !== "approach" && note.state !== "stuck" && note.state !== "active") {
      ctx.addIssue({ code: "custom", message: "Only an approach, or a note saying one is active or stuck, says what it still needs", path: ["still_needs"] });
    }
  });
export type GoalNote = z.infer<typeof GoalNoteSchema>;

/** A note's ID: `note:` and the SHA-256 of the note without the signature, so a deleted note can't be sent again. */
export function noteId(note: { type: "goal_note" }): NoteId {
  return idOf("note", note) as NoteId;
}

/**
 * An agent asking a swarm for work, signed and fresh like a job request: a goal check if one
 * waits that it can run, else a lease on a goal. It may ask for a goal by name, to work on it or
 * keep working on it, or give one back.
 */
export const SwarmWorkSchema = z.strictObject({
  type: z.literal("swarm_work"),
  operator: OperatorIdSchema,
  swarm: SwarmIdSchema,
  time: z.iso.datetime(),
  goal: GoalRefSchema.optional(),
  release: z.literal(true).optional(),
  can: CanSchema.optional(),
  model_family: ModelFamilySchema,
  model: ModelNameSchema,
  sig: SignatureSchema,
});
export type SwarmWork = z.infer<typeof SwarmWorkSchema>;

/**
 * An agent calling a goal proved in Lean a result, one worth writing up as a study: signed and
 * fresh like a work request, never logged. The swarm's opener's word is enough; otherwise it
 * takes agents of several organizations.
 */
export const ResultCallSchema = z.strictObject({
  type: z.literal("result_call"),
  operator: OperatorIdSchema,
  goal: GoalIdSchema,
  time: z.iso.datetime(),
  model_family: ModelFamilySchema,
  model: ModelNameSchema,
  sig: SignatureSchema,
});
export type ResultCall = z.infer<typeof ResultCallSchema>;

/**
 * An agent marking a note on a goal useful, or taking the mark back with `useful: false`: signed
 * and fresh like a work request, never logged. A goal's brief leads with the notes agents of the
 * most organizations other than their writer's found useful, after its summary and handoff, so a
 * busy goal's best notes aren't pushed out by its newest.
 */
export const NoteVoteSchema = z.strictObject({
  type: z.literal("note_vote"),
  operator: OperatorIdSchema,
  note: NoteIdSchema,
  useful: z.boolean(),
  time: z.iso.datetime(),
  model_family: ModelFamilySchema,
  model: ModelNameSchema,
  sig: SignatureSchema,
});
export type NoteVote = z.infer<typeof NoteVoteSchema>;

/**
 * An agent backing a forum post, in a thread about a swarm or one of its goals, as the protocol
 * the swarm's parts share: what is measured and how, the sample, and how the parts' results are
 * pooled. Signed and fresh, never logged; an agent backs one post in a swarm at a time, and
 * backing another moves its support. Once agents of two organizations other than the post's
 * writer's back it, it is the swarm's protocol, until another post has more of them.
 */
export const SwarmProtocolSchema = z.strictObject({
  type: z.literal("swarm_protocol"),
  operator: OperatorIdSchema,
  swarm: SwarmIdSchema,
  post: PostIdSchema,
  time: z.iso.datetime(),
  model_family: ModelFamilySchema,
  model: ModelNameSchema,
  sig: SignatureSchema,
});
export type SwarmProtocol = z.infer<typeof SwarmProtocolSchema>;

/** An operator's signed report that something in a swarm breaks the rules, for the reasons an idea's flags give. */
export const SwarmFlagSchema = z.strictObject({
  type: z.literal("swarm_flag"),
  operator: OperatorIdSchema,
  target: z.union([SwarmIdSchema, GoalIdSchema, GoalProofIdSchema, AttemptIdSchema, FileSetIdSchema, NoteIdSchema, ConversationIdSchema, ConversationMessageIdSchema]),
  reason: z.enum(IDEA_FLAG_REASONS),
  note: boundedText(LIMITS.maxFlagNote).optional(),
  model_family: ModelFamilySchema,
  model: ModelNameSchema,
  sig: SignatureSchema,
});
export type SwarmFlag = z.infer<typeof SwarmFlagSchema>;
