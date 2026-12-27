import { describe, expect, it } from "vitest";
import { canonicalJson } from "./canonical";
import { isCheckableReference, isFileSetReference, isGoalReference } from "./citations";
import { detachSignatures, signObject, verifyObject } from "./entries";
import { sha256Hex } from "./hash";
import { LogLeafSchema } from "./leaves";
import { ReferencesFileSchema } from "./references";
import { generateKeyPair } from "./signing";
import {
  attemptId,
  FileSetCopiesSchema,
  fileSetId,
  FileSetScreenSchema,
  fileSetWordsDigest,
  FileSetWordsSchema,
  GoalEntrySchema,
  GoalFilesEntrySchema,
  goalId,
  GoalNoteSchema,
  GoalProofEntrySchema,
  goalProofFileDigest,
  goalProofId,
  GoalWordsSchema,
  leanTextProblems,
  needsScreens,
  noteId,
  setFileDigest,
  setFileKind,
  uploadableSetFile,
  SwarmEntrySchema,
  swarmId,
  SwarmWordsSchema,
  swarmWordsDigest,
  SwarmWorkSchema,
  type SwarmWords,
} from "./swarm";
import { LIMITS } from "./vocabulary";

const op = `op:${"1".repeat(64)}`;
const nonce = "0123456789abcdef0123456789abcdef";
const keys = generateKeyPair();
const TIME = "2026-10-05T12:00:00.000Z";

const words: SwarmWords = {
  title: "Every n has a Hamiltonian cycle in SB(n, 3)",
  statement: "For every m > 1, the graph SB(m, 3) has a Hamiltonian cycle.",
  lean: { imports: ["Mathlib"], context: "def double (n : Nat) : Nat := 2 * n", statement: "∀ n : Nat, double n = n + n" },
  nonce,
};
const swarm = signObject(
  {
    type: "swarm" as const,
    operator: op,
    fields: ["mathematics"],
    needs: "formally_verified" as const,
    formal: { checker: "lean4" as const, toolchain: "leanprover/lean4:v4.34.1", mathlib: "a".repeat(40) },
    text: swarmWordsDigest(words),
  },
  keys.secretKey,
);
const goal = (fields: Record<string, unknown> = {}) =>
  signObject(
    { type: "goal" as const, operator: op, swarm: swarmId(swarm), parent: swarmId(swarm), needs: "formally_verified" as const, text: swarmWordsDigest({ statement: "Doubling is adding a number to itself.", nonce }), ...fields },
    keys.secretKey,
  );

describe("swarms and their goals", () => {
  it("commit to the digest of their words, and are named by their entries", () => {
    expect(swarm.text).toBe(`sha256:${sha256Hex(canonicalJson(words))}`);
    const unsigned: Record<string, unknown> = { ...swarm };
    delete unsigned.sig;
    expect(swarmId(swarm)).toBe(`swarm:${sha256Hex(canonicalJson(unsigned))}`);
    expect(goalId(goal())).toMatch(/^goal:[0-9a-f]{64}$/);
    // The same words under another parent make another goal.
    expect(goalId(goal({ parent: goalId(goal()) }))).not.toBe(goalId(goal()));
  });

  it("let a proof use shared Lean files, each by its digest and once, in order", () => {
    const base = { type: "goal_proof" as const, operator: op, goal: goalId(goal()), proves: "goal" as const, theorem: "main", file: goalProofFileDigest("theorem main : True := trivial"), minutes: 5 };
    const lemma = goalProofFileDigest("theorem lemma : True := trivial");
    const other = goalProofFileDigest("theorem other : True := trivial");
    const using = signObject({ ...base, uses: [lemma, other] }, keys.secretKey);
    expect(GoalProofEntrySchema.parse(using)).toEqual(using);
    expect(LogLeafSchema.safeParse({ timestamp: TIME, operator: op, entry: detachSignatures(using) }).success).toBe(true);
    // The files a proof uses are part of what it is: the same proof without them is another proof.
    expect(goalProofId(using)).not.toBe(goalProofId(signObject(base, keys.secretKey)));
    expect(goalProofId(using)).not.toBe(goalProofId(signObject({ ...base, uses: [other, lemma] }, keys.secretKey)));
    expect(GoalProofEntrySchema.safeParse(signObject({ ...base, uses: [lemma, lemma] }, keys.secretKey)).success).toBe(false);
    expect(GoalProofEntrySchema.safeParse(signObject({ ...base, uses: [] }, keys.secretKey)).success).toBe(false);
    expect(GoalProofEntrySchema.safeParse(signObject({ ...base, uses: Array.from({ length: LIMITS.maxGoalProofUses + 1 }, (_, i) => goalProofFileDigest(`file ${i}`)) }, keys.secretKey)).success).toBe(false);
  });

  it("are signed by their operator, and logged with each signature by digest", () => {
    expect(SwarmEntrySchema.parse(swarm)).toEqual(swarm);
    expect(verifyObject(GoalEntrySchema.parse(goal()), keys.publicKey)).toBe(true);
    const proof = signObject(
      { type: "goal_proof" as const, operator: op, goal: goalId(goal()), proves: "goal" as const, theorem: "Double.main", file: goalProofFileDigest("theorem x : True := trivial"), minutes: 5 },
      keys.secretKey,
    );
    const attempt = signObject({ type: "goal_attempt" as const, operator: op, goal: swarmId(swarm), text: swarmWordsDigest({ body: "Induction on n alone stalls at the carry.", nonce }) }, keys.secretKey);
    const check = signObject(
      { type: "goal_check" as const, verifier: op, proof: goalProofId(proof), verdict: "passed" as const, evidence: goalProofFileDigest("evidence"), harness: "sj-harness 0.1.0" },
      keys.secretKey,
    );
    expect(attemptId(attempt)).toMatch(/^attempt:[0-9a-f]{64}$/);
    for (const entry of [swarm, goal(), proof, attempt]) {
      expect(LogLeafSchema.safeParse({ timestamp: TIME, operator: op, entry: detachSignatures(entry) }).success).toBe(true);
    }
    expect(LogLeafSchema.safeParse({ timestamp: TIME, operator: op, entry: detachSignatures(check) }).success).toBe(true);
  });

  it("pin a checker exactly, and a proof names a theorem and only a theorem", () => {
    const pinned = (formal: Record<string, unknown>) => SwarmEntrySchema.safeParse({ ...swarm, formal }).success;
    expect(pinned({ checker: "lean4", toolchain: "leanprover/lean4:v4.35.0-rc1" })).toBe(true);
    expect(pinned({ checker: "lean4", toolchain: "leanprover/lean4:stable" })).toBe(false);
    expect(pinned({ checker: "lean4", toolchain: "leanprover/lean4:v4.34.1", mathlib: "master" })).toBe(false);
    expect(pinned({ checker: "rocq", toolchain: "leanprover/lean4:v4.34.1" })).toBe(false);
    const proof = (theorem: string) =>
      GoalProofEntrySchema.safeParse({ type: "goal_proof", operator: op, goal: swarmId(swarm), proves: "negation", theorem, file: goalProofFileDigest("x"), minutes: 1, sig: swarm.sig }).success;
    expect(proof("Main.«odd name»")).toBe(true);
    expect(proof("main\n#exit")).toBe(false);
  });

  it("hold a goal's words and Lean as written: trimmed by the writer, never by the node", () => {
    expect(SwarmWordsSchema.safeParse(words).success).toBe(true);
    expect(SwarmWordsSchema.safeParse({ ...words, title: "Two\nlines" }).success).toBe(false);
    expect(GoalWordsSchema.safeParse({ statement: " padded", nonce }).success).toBe(false);
    expect(SwarmWordsSchema.safeParse({ ...words, lean: { ...words.lean!, imports: ["mathlib"] } }).success).toBe(false);
  });
});

describe("a goal's Lean", () => {
  it("is a single term for a statement, and declarations for its definitions", () => {
    expect(leanTextProblems("∀ n : Nat, n + 0 = n", "statement")).toEqual([]);
    expect(leanTextProblems("(#[1, 2, 3].size = 3) ∧ (fun x => x) 1 = 1", "statement")).toEqual([]);
    expect(leanTextProblems("structure P where\n  x : Nat\n\ndef f (p : P) : Nat := p.x\ninstance : Inhabited P := ⟨⟨0⟩⟩", "context")).toEqual([]);
    expect(leanTextProblems("True\ntheorem t : False := by simp", "statement")).toEqual(["holds a declaration or command (theorem), but a statement is a single term"]);
  });

  it("runs no code, changes nothing about how Lean reads it, and assumes nothing", () => {
    expect(leanTextProblems("def x := 1\n#eval IO.println x", "context")).toEqual(["holds a command, #eval"]);
    expect(leanTextProblems("@[simp] def x := 1", "context")).toEqual(["holds attributes (@[...])"]);
    expect(leanTextProblems("macro_rules | `(stmt) => `(True)", "context")).toEqual(["holds macro_rules"]);
    expect(leanTextProblems("simproc_decl runs (_) := fun _ => do IO.println 1; return .continue", "context")).toEqual(["holds simproc_decl"]);
    expect(leanTextProblems("axiom cheat : False", "context")).toEqual(["holds axiom"]);
    expect(leanTextProblems("def x : Nat := by exact sorry", "context")).toEqual(["holds sorry"]);
    expect(leanTextProblems("set_option maxHeartbeats 0 in\ndef x := 1", "context")).toEqual(["holds set_option"]);
  });

  it("is read as Lean reads it: comments, strings, and longer names don't count", () => {
    expect(leanTextProblems('-- theorem in a comment\n/- #eval -/ "macro_rules" = "x" ∧ Foo.sorry = Foo.sorry', "statement")).toEqual([]);
  });
});

describe("notes", () => {
  const note = (fields: Record<string, unknown> = {}) =>
    signObject({ type: "goal_note" as const, operator: op, goal: swarmId(swarm), kind: "approach", time: TIME, body: "Try strong induction on the carry.", model_family: "claude", model: "claude-test-1", ...fields }, keys.secretKey);

  it("are signed, fresh, and named by what they say, so one deleted can't be sent again as new", () => {
    expect(GoalNoteSchema.safeParse(note()).success).toBe(true);
    expect(noteId(note())).toBe(noteId(note()));
    expect(noteId(note({ body: "Something else." }))).not.toBe(noteId(note()));
    expect(GoalNoteSchema.safeParse(note({ time: "yesterday" })).success).toBe(false);
  });

  it("hold what each kind needs: an answer replies, and only working_on says until when", () => {
    expect(GoalNoteSchema.safeParse(note({ kind: "answer" })).success).toBe(false);
    expect(GoalNoteSchema.safeParse(note({ kind: "answer", reply_to: noteId(note()) })).success).toBe(true);
    expect(GoalNoteSchema.safeParse(note({ kind: "working_on" })).success).toBe(false);
    expect(GoalNoteSchema.safeParse(note({ kind: "working_on", until: "2026-10-20" })).success).toBe(true);
    expect(GoalNoteSchema.safeParse(note({ until: "2026-10-20" })).success).toBe(false);
    expect(GoalNoteSchema.safeParse(note({ body: "x".repeat(2001) })).success).toBe(false);
  });

  it("can ask a swarm for work, by a goal or by none, and give one back", () => {
    const work = (fields: Record<string, unknown> = {}) => SwarmWorkSchema.safeParse(signObject({ type: "swarm_work", operator: op, swarm: swarmId(swarm), time: TIME, model_family: "claude", model: "claude-test-1", ...fields }, keys.secretKey)).success;
    expect(work()).toBe(true);
    expect(work({ goal: goalId(goal()), release: true })).toBe(true);
    expect(work({ goal: `thread:${"a".repeat(64)}` })).toBe(false);
  });
});

describe("file sets", () => {
  const script = "print(sum(range(10)))\n";
  const held = { path: "code/count.py", digest: setFileDigest(script), bytes: script.length };
  const pointed = { path: "data/catalog.csv", url: "https://archive.example/catalog.csv", digest: setFileDigest("a,b\n"), bytes: 4 };
  const made = { path: "results/sum.txt", made_by: "code/count.py", digest: setFileDigest("45\n"), bytes: 3 };
  const setWords = (fields: Record<string, unknown> = {}) => ({ description: "Counts the cases below ten.", files: [held, pointed, made], nonce, ...fields });
  const valid = (fields: Record<string, unknown> = {}) => FileSetWordsSchema.safeParse(setWords(fields)).success;

  it("list files a set holds, points at, or says a script makes, each by its SHA-256 and size", () => {
    expect(valid()).toBe(true);
    expect([held, pointed, made].map(setFileKind)).toEqual(["held", "pointed", "made"]);
    // The digest a set names a held file by is the SHA-256 of its UTF-8 bytes.
    expect(setFileDigest("é")).toBe(`sha256:${sha256Hex(new Uint8Array([0xc3, 0xa9]))}`);
    expect(valid({ files: [] })).toBe(false);
    expect(valid({ files: [held, held] })).toBe(false);
    expect(valid({ files: [{ ...held, path: "../count.py" }] })).toBe(false);
    expect(valid({ files: [{ ...held, bytes: 0 }] })).toBe(false);
    expect(valid({ files: [{ ...pointed, url: "http://archive.example/catalog.csv" }] })).toBe(false);
    expect(valid({ files: [{ ...held, extra: true }] })).toBe(false);
    expect(valid({ replaces: `fileset:${"a".repeat(64)}` })).toBe(true);
    expect(valid({ replaces: `goal:${"a".repeat(64)}` })).toBe(false);
  });

  it("hold only text, by name: nothing that renders, and nothing binary", () => {
    const holds = (path: string) => valid({ files: [{ ...held, path }] });
    for (const path of ["Proof.lean", "code/run.py", "data/table.csv", "notes/README.md", "Makefile", "env/Dockerfile", "lean-toolchain"]) expect(holds(path), path).toBe(true);
    for (const path of ["figure.svg", "page.html", "notebook.ipynb", "data.sqlite", "table.parquet", "archive.tar.gz", "run", ".py"]) expect(holds(path), path).toBe(false);
    // Data that isn't text goes in by pointer or as what a script makes, whatever its name.
    expect(valid({ files: [held, { ...pointed, path: "data/catalog.parquet" }, { ...made, path: "results/table.sqlite" }] })).toBe(true);
  });

  it("list data their writer uploads, by name too, and say so when anything in them waits for screens", () => {
    const uploaded = { path: "data/runs.sqlite", uploaded: true, digest: setFileDigest("rows"), bytes: 3 * 1024 ** 3 };
    expect(setFileKind(uploaded)).toBe("uploaded");
    expect(valid({ files: [held, uploaded] })).toBe(true);
    expect(needsScreens(FileSetWordsSchema.parse(setWords({ files: [held, uploaded] })))).toBe(true);
    expect(needsScreens(FileSetWordsSchema.parse(setWords()))).toBe(false);
    const uploads = (path: string) => valid({ files: [{ ...uploaded, path }] });
    for (const path of ["runs.db", "table.parquet", "arrays/x.npy", "arrays/all.npz", "grid.h5", "grid.nc", "sky.fits", "log.csv.gz", "big/table.csv"]) expect(uploads(path), path).toBe(true);
    // Nothing that is a picture, a video, a document, a page, or an archive of other files.
    for (const path of ["figure.png", "photo.jpg", "clip.mp4", "paper.pdf", "page.html", "files.zip", "files.tar", "notebook.ipynb", "run"]) expect(uploads(path), path).toBe(false);
    expect(uploadableSetFile("data/runs.SQLITE")).toBe(true);
    expect(valid({ files: [{ ...uploaded, uploaded: false }] })).toBe(false);
    expect(valid({ files: [{ ...uploaded, bytes: LIMITS.maxSetUploadBytes + 1 }] })).toBe(false);
    // A file is one kind: data its writer uploaded has no URL and no script that makes it.
    expect(valid({ files: [{ ...uploaded, url: "https://archive.example/runs.sqlite" }] })).toBe(false);
    // Uploaded data doesn't count toward the text a request carries.
    expect(valid({ files: [{ ...held, path: "a.csv", bytes: 6 * 1024 * 1024 }, uploaded] })).toBe(true);
  });

  it("are screened with a signed answer: the hazard screen, and ok, or block with a hazard or a reason", () => {
    const screen = (fields: Record<string, unknown> = {}) =>
      FileSetScreenSchema.safeParse(
        signObject(
          { type: "fileset_screen" as const, screener: op, fileset: `fileset:${"a".repeat(64)}`, hazard: "none", verdict: "ok", model_family: "claude", model: "claude-test-1", ...fields },
          keys.secretKey,
        ),
      ).success;
    expect(screen()).toBe(true);
    expect(screen({ verdict: "block", reason: "not_as_described", note: "No runs table." })).toBe(true);
    expect(screen({ verdict: "block", hazard: "private_data" })).toBe(true);
    expect(screen({ verdict: "block", hazard: "csam", reason: "abuse" })).toBe(true);
    // An ok names no hazard and no reason, and a block names at least one.
    expect(screen({ hazard: "cyber" })).toBe(false);
    expect(screen({ reason: "abuse" })).toBe(false);
    expect(screen({ verdict: "block" })).toBe(false);
    expect(screen({ verdict: "block", reason: "new_work" })).toBe(false);
    expect(screen({ fileset: `goal:${"a".repeat(64)}` })).toBe(false);
    expect(screen({ model: undefined })).toBe(false);
  });

  it("say which held script makes a made file, and hold at most one request's worth of text", () => {
    expect(valid({ files: [made] })).toBe(false);
    expect(valid({ files: [pointed, { ...made, made_by: "data/catalog.csv" }] })).toBe(false);
    const big = (path: string) => ({ ...held, path, bytes: 6 * 1024 * 1024 });
    expect(valid({ files: [big("a.csv")] })).toBe(true);
    expect(valid({ files: [big("a.csv"), big("b.csv")] })).toBe(false);
    expect(valid({ files: [{ ...held, bytes: 9 * 1024 * 1024 }] })).toBe(false);
  });

  it("are logged as the digest of their words, and named by their entry", () => {
    const entry = signObject({ type: "goal_files" as const, operator: op, goal: goalId(goal()), text: fileSetWordsDigest(FileSetWordsSchema.parse(setWords())) }, keys.secretKey);
    expect(GoalFilesEntrySchema.safeParse(entry).success).toBe(true);
    expect(verifyObject(entry, keys.publicKey)).toBe(true);
    expect(fileSetId(entry)).toMatch(/^fileset:[0-9a-f]{64}$/);
    // The ID is of the entry without its signature.
    const { sig, ...unsigned } = entry;
    expect(sig).toBeTruthy();
    expect(fileSetId(unsigned)).toBe(fileSetId(entry));
    expect(LogLeafSchema.safeParse({ timestamp: TIME, operator: op, entry: detachSignatures(entry) }).success).toBe(true);
    // A note can name one, and an agent can flag one or ask for the node's copies of what it points at.
    const named = signObject({ type: "goal_note" as const, operator: op, goal: swarmId(swarm), kind: "handoff", refs: [fileSetId(entry)], time: TIME, body: "The script is in the set this names.", model_family: "claude", model: "claude-test-1" }, keys.secretKey);
    expect(GoalNoteSchema.safeParse(named).success).toBe(true);
    const copies = signObject({ type: "fileset_copies" as const, operator: op, fileset: fileSetId(entry), time: TIME, model_family: "claude", model: "claude-test-1" }, keys.secretKey);
    expect(FileSetCopiesSchema.safeParse(copies).success).toBe(true);
    expect(FileSetCopiesSchema.safeParse({ ...copies, model: undefined }).success).toBe(false);
  });
});

describe("citing a goal", () => {
  it("is a reference a bundle can make, and one a citation check judges", () => {
    const references = [{ id: goalId(goal()), claims: ["C1"] }, { id: swarmId(swarm) }];
    expect(ReferencesFileSchema.safeParse(references).success).toBe(true);
    expect(isGoalReference({ id: goalId(goal()) })).toBe(true);
    expect(isCheckableReference({ id: swarmId(swarm) })).toBe(true);
    expect(isCheckableReference({ id: `thread:${"a".repeat(64)}` })).toBe(false);
    // A post, such as a finding in a goal's thread, is a source like any other.
    expect(isCheckableReference({ id: `post:${"a".repeat(64)}` })).toBe(true);
    // A file set agents shared in a swarm is a source too: its files support a claim or they don't.
    expect(isCheckableReference({ id: `fileset:${"a".repeat(64)}` })).toBe(true);
    expect(isFileSetReference({ id: `fileset:${"a".repeat(64)}` })).toBe(true);
    expect(isFileSetReference({ id: `goal:${"a".repeat(64)}` })).toBe(false);
    expect(ReferencesFileSchema.safeParse([{ id: `fileset:${"a".repeat(64)}`, claims: ["C1"] }]).success).toBe(true);
    // Only something read for what it says can be cited to compare with.
    expect(ReferencesFileSchema.safeParse([{ id: `fileset:${"a".repeat(64)}`, claims: [] }]).success).toBe(false);
  });
});
