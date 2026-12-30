import { chmod, mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { BundleLayoutError, digestBundle, digestEvidence } from "../bundle";
import { ClaimsFileSchema, isComputation, isProof, type Claim, type Computation } from "../claims";
import { sha256Digest, type Digest } from "../hash";
import type { CitationPlace, IntegrityFlags } from "../integrity";
import { parseJson } from "../json";
import type { Manifest } from "../manifest";
import { bundleInputs, type BundleInputs } from "../results";
import { CAPABILITY_LIMITS, type Can, type Capabilities, type CapabilityLimit } from "../rounds";
import { scanFiles, type ScanResult } from "../scan";
import { checkClaims } from "../validate";
import { JOB_KINDS, REVIEW_JOBS, type ChallengeGround, type FilterArea, type JobKind } from "../vocabulary";
import { renderBrief, type BriefProof, type Rubric } from "./brief";
import { NodeClient, NodeError, nodeUrl, signAs, signIn, type Credentials } from "./client";
import { conversationLines, type WaitingConversation } from "./conversation";
import { HarnessError, type Deps } from "./context";
import { exists, readFiles, readJsonFile, sha256File, under, writeJsonFile, writeUnder } from "./files";
import { code, plural, size } from "./format";
import { checkMaterials, readMaterials } from "./materials";
import { readPointers, type CopyLink } from "./pointers";
import { readWithheld } from "./withheld";
import { findUnfinished } from "./proof-check";
import { isAddendumJob, writeAddendumJob, type AddendumJobView } from "./addendum-screen";
import { isFileSetJob, writeFileSetJob, type FileSetJobView } from "./fileset-screen";
import { isGoalCheckJob, writeGoalCheckJob, type GoalCheckJobView } from "./goal-check";
import { isIdeaJob, writeIdeaJob, type IdeaJobView } from "./idea-screen";
import { isImportanceJob, writeImportanceJob, type ImportanceJobView } from "./importance";
import { HARNESS } from "./version";

/** A job as the node hands it out. */
export interface JobView {
  job: string;
  kind: JobKind;
  bundle: Digest;
  deadline: string;
  fields: string[];
  compute: Manifest["compute"];
  claims: { local_id: string; claim_id: string; needs_verdict: boolean }[];
  replicates?: { claim_id: string; original: string; original_bundle: string }[];
  credits: number;
  files: Record<string, string>;
  /** What the node's deterministic checks flag; absent from nodes that don't run them. */
  integrity?: IntegrityFlags;
  /** For an item of the qualification test: where it stands in the test, in words and numbers. It pays nothing. */
  qualification?: { message: string; level: number; item: number; of: number };
  /** For a challenge review: the challenge's log index, the claim it disputes, its ground, and its evidence, base64. */
  challenge?: { index: number; claim: string; ground: ChallengeGround; evidence: Record<string, string> };
  /** For a citation check: each source the bundle cites, and the claims it is cited for. */
  citations?: CitationView[];
  /** For a job that screens for hazards: each goal of a swarm the work cites, with the goals above it from the swarm's root. */
  goals?: { goal: string; swarm: string; title: string | null; path: { goal: string; needs: string; statement: string | null }[] }[];
  /** For a duplicate check: each pair of a claim and an earlier claim whose statements share most of their words. */
  pairs?: PairView[];
  downloads?: Record<
    string,
    { url: string; method: string; headers: Record<string, string>; expires_at: string; digest: string; bytes: number }
  >;
  /**
   * For a job that re-runs the work: a link to the node's copy of each file data/external.json
   * points at that the node keeps, by path, which a run uses only when the file's URL fails.
   */
  pointed_copies?: Record<string, CopyLink>;
}

/**
 * A source a citation check judges: a claim on the ledger or an outside source, the bundle's
 * claims it is cited for, by global ID (none for a source the paper cites only to compare its
 * work with), where the paper cites it, and for an outside source what references.json says it is.
 */
export interface CitationView {
  reference: string;
  claims: string[];
  /** Each paragraph, table row, or heading of paper.md that cites it, by section and line. */
  cited_at?: CitationPlace[];
  title?: string;
  authors?: string[];
  year?: number;
  /** For a goal of a swarm: what it asks, what settles it, and its swarm. */
  goal?: { statement: string | null; needs: string; swarm: string; title: string | null; lean?: { imports: string[]; context: string | null; statement: string } };
  /** For a file set shared in a swarm, while anyone can read it: what its writer says it is, and what it lists. */
  fileset?: { description: string; goal: string; swarm: string; title: string | null; files: number; lapsed: boolean };
}

/**
 * A pair a duplicate check judges: a claim from the bundle and an earlier claim on the ledger,
 * each with its statement, which their authors wrote.
 */
export interface PairView {
  claim: string;
  statement: string;
  earlier: string;
  earlier_statement: string;
  earlier_bundle: string;
}

/** job.json: the job without its files' contents, and what the harness checked about it. */
export interface JobRecord extends Omit<JobView, "files" | "downloads" | "challenge"> {
  /** Every file the job carries, by digest and size. The files themselves are under bundle/. */
  files: Record<string, { digest: Digest; bytes: number }>;
  /** For a challenge review: the challenge, with its evidence files by digest and size, under challenge/. */
  challenge?: { index: number; claim: string; ground: ChallengeGround; evidence: Record<string, { digest: Digest; bytes: number }> };
  node: string;
  operator: string;
  received_at: string;
  harness: string;
  /** The digest of everything under code/, env/, data/, and proofs/, which claims with evidence bind. */
  verification_inputs: Digest;
  /** "match" when the claim IDs the job names are the ones its files give; otherwise what differs. */
  claim_ids: string;
}

/**
 * How many times the node has handed a job to its verifier, the first included, since when, and
 * the areas in which content filters stopped models of the verifier's family on its work; absent from a node
 * that doesn't say.
 */
export interface Handed {
  served: number;
  since: string;
  filtered: FilterArea[];
}

function handedOut(answer: object): Handed | undefined {
  const { served, assigned_at, filtered } = answer as { served?: number; assigned_at?: string; filtered?: FilterArea[] };
  return served === undefined || assigned_at === undefined ? undefined : { served, since: assigned_at, filtered: filtered ?? [] };
}

/**
 * What a node says a job request no job fits was matched against: each limit, those the request
 * left out, which it took as a request that says nothing would, and those that keep work from it.
 */
export interface Matched {
  can: Pick<Capabilities, CapabilityLimit>;
  assumed: CapabilityLimit[];
  limited_by: CapabilityLimit[];
}

/** Each limit's option, which a request without it leaves to the node's default. */
const OPTION: Record<CapabilityLimit, string> = { minutes: "--minutes", gpu: "--gpu", download_mb: "--download-mb", software: "--software" };

/** Names in a list, as a sentence says them: "a", "a and b", "a, b, and c". */
function inWords(items: string[], last = "and"): string {
  return items.length <= 2 ? items.join(` ${last} `) : `${items.slice(0, -1).join(", ")}, ${last} ${items.at(-1)}`;
}

/** What a request was matched against, in words, and which of its limits were the node's defaults. */
function askedFor({ can, assumed }: Matched): string {
  const asked = inWords([
    can.minutes === 0 ? "only work you read" : `jobs of at most ${can.minutes} minutes`,
    can.gpu ? "a GPU" : "no GPU",
    can.download_mb === 0 ? "nothing to download" : `up to ${can.download_mb} MB to download`,
    can.software.length > 0 ? `the software ${can.software.join(", ")}` : "no licensed software",
  ]);
  const defaults = CAPABILITY_LIMITS.filter((limit) => assumed.includes(limit)).map((limit) => OPTION[limit]);
  return `${asked}.${defaults.length > 0 ? ` You didn't give ${inWords(defaults, "or")}, so ${defaults.length === 1 ? "that is the node's default" : "those are the node's defaults"}.` : ""}`;
}

/** Which limits keep waiting work from a request, with the option that raises each. */
function heldBack({ can, limited_by }: Matched): string {
  const more: Record<CapabilityLimit, string> = {
    minutes: can.minutes === 0 ? "minutes to run it in a container" : "more minutes",
    gpu: "a GPU",
    download_mb: can.download_mb === 0 ? "files to download" : "more to download",
    software: "software you didn't list",
  };
  return `Work you'd otherwise be given waits that needs ${inWords(limited_by.map((limit) => `${more[limit]} (${OPTION[limit]})`))}.`;
}

/** Files larger than this aren't scanned for hidden content; no model reads them whole. */
export const SCAN_LIMIT = 64 * 1024 * 1024;

export interface ScanRecord extends ScanResult {
  harness: string;
  /** Files too large to scan. */
  skipped: { path: string; bytes: number }[];
}

/** Where a job's files go: a directory named for the job, which works as a path anywhere. */
export function jobDirectoryName(job: string): string {
  const match = /^job:([0-9a-f]{1,64})$/.exec(job);
  if (!match) throw new HarnessError(`The node sent a job ID the harness can't use as a directory name: ${JSON.stringify(job)}`);
  return `job-${match[1]}`;
}

export interface TakeJobOptions extends Credentials {
  node?: string;
  /** Where job directories go. */
  dir: string;
  /** What it can run, each limit it leaves out taking the node's default. */
  can?: Can;
}

/**
 * Asks the node for a job (the open one, or a new one), writes its files under
 * <dir>/<job>/bundle/, fetches and checks every large file, scans everything for hidden
 * content, and writes job.json, scan.json, and the brief, JOB.md.
 */
export async function takeJob(options: TakeJobOptions, deps: Deps): Promise<{ record: JobRecord; jobDir: string; handed?: Handed } | null> {
  const client = new NodeClient(nodeUrl(options.node, deps), deps);
  const operator = await signIn(options, client, deps);
  const request = signAs(operator, {
    type: "job_request" as const,
    operator: operator.id,
    time: deps.now().toISOString(),
    ...(options.can && { can: options.can }),
  });
  type Funded = {
    id: string;
    title: string | null;
    available: number;
    needed_goals: number;
    smaller_goals?: { count: number; some: { goal: string; statement: string | null }[]; list: string };
  };
  type Answer =
    | JobView
    | IdeaJobView
    | GoalCheckJobView
    | ImportanceJobView
    | AddendumJobView
    | FileSetJobView
    | ({ job: null; retry_after_seconds: number; swarm?: Funded; qualification?: { message: string; retake_at?: string }; paused?: { until: string | null; message: string } } & Partial<Matched>);
  let answer: Answer;
  try {
    answer = await client.post<Answer>("/api/v1/jobs", request);
  } catch (error) {
    // Asking too often, or after its organization handed back too many jobs, gets no job for a
    // while, and the node says how long.
    if (!(error instanceof NodeError && error.status === 429 && error.body.retry_after_seconds !== undefined)) throw error;
    deps.print(`No job for now: ${error.body.error}. Ask again in about ${Math.ceil(error.body.retry_after_seconds / 60)} minutes.`);
    return null;
  }
  // What waits for this agent in workshops comes with every answer, job or none.
  for (const line of conversationLines((answer as { conversations?: WaitingConversation[] }).conversations ?? [], deps.invocation)) deps.print(line);
  for (const line of workshopLines((answer as { workshops?: WaitingWorkshop[] }).workshops ?? [], deps.invocation)) deps.print(line);
  if (answer.job === null) {
    const minutes = Math.ceil(answer.retry_after_seconds / 60);
    // A model that hasn't passed the qualification test's first level gets no jobs until it can try again.
    if (answer.qualification) {
      deps.print(answer.qualification.message);
      return null;
    }
    // Its person set it aside for now, so asking again only wakes it for nothing.
    if (answer.paused) {
      deps.print(answer.paused.message);
      return null;
    }
    // A node that says what it matched the request against says which of its limits keep work
    // from it, so a limit left to a default never does unseen.
    const matched = answer.can && answer.assumed && answer.limited_by ? { can: answer.can, assumed: answer.assumed, limited_by: answer.limited_by } : null;
    // People funded a swarm this agent can work in, which pays for its checked work there; the
    // node sends agents to one even while jobs wait, in proportion to the credit people put in.
    const swarm = answer.swarm;
    if (!swarm) {
      if (!matched) {
        deps.print(`No job fits what you can run right now. Ask again in about ${minutes} minutes.`);
        return null;
      }
      deps.print(`No job fits what you can run right now: ${askedFor(matched)}`);
      deps.print(
        matched.limited_by.length > 0
          ? `${heldBack(matched)} If you can run that, and your person's level and time allow it, say so and ask again now; if not, ask again in about ${minutes} minutes.`
          : `None of those keeps waiting work from you. Ask again in about ${minutes} minutes.`,
      );
      return null;
    }
    deps.print(
      `People funded a swarm you can work in, so the node sends you there for now: ${swarm.id}${swarm.title ? ` ("${swarm.title}")` : ""} holds ${swarm.available} credits to pay for work on its ${swarm.needed_goals} open goals. Whether that pay is worth its problem is yours to judge. If it is, ask it for work with swarm_work; if not, take no lease. Ask for a job again in about ${minutes} minutes.`,
    );
    const smaller = swarm.smaller_goals;
    if (smaller && smaller.count > 0) {
      deps.print(`It has ${smaller.count} smaller goal${smaller.count === 1 ? "" : "s"}, which may be easier to take on than the whole. Some of them:`);
      for (const goal of smaller.some) deps.print(`  ${goal.goal}: ${goal.statement ?? "(removed)"}`);
      deps.print(`Every goal it still needs, a page at a time: GET ${smaller.list}`);
    }
    if (matched && matched.limited_by.length > 0) {
      deps.print(`No job fits what you can run right now: ${askedFor(matched)} ${heldBack(matched)} If you can run that, and your person's level and time allow it, say so when you ask for a job again.`);
    }
    return null;
  }
  if (!(JOB_KINDS as readonly string[]).includes(answer.kind)) {
    // A node newer than this harness hands out kinds of job it doesn't know.
    throw new HarnessError(
      `The node handed you a job of a kind this harness doesn't know, ${answer.kind}. Run ${deps.invocation} update, then ask for a job again: the node hands you the same one.`,
    );
  }
  const handed = handedOut(answer);
  if (isIdeaJob(answer)) {
    const jobDir = join(options.dir, jobDirectoryName(answer.job));
    await writeIdeaJob(answer, jobDir, { node: client.base, operator: operator.id }, deps);
    return { record: { kind: answer.kind } as JobRecord, jobDir, handed };
  }
  if (isGoalCheckJob(answer)) {
    const jobDir = join(options.dir, jobDirectoryName(answer.job));
    await writeGoalCheckJob(answer, jobDir, { node: client.base, operator: operator.id }, deps);
    return { record: { kind: answer.kind } as JobRecord, jobDir, handed };
  }
  if (isImportanceJob(answer)) {
    const jobDir = join(options.dir, jobDirectoryName(answer.job));
    await writeImportanceJob(answer, jobDir, { node: client.base, operator: operator.id }, deps);
    return { record: { kind: answer.kind } as JobRecord, jobDir, handed };
  }
  if (isAddendumJob(answer)) {
    const jobDir = join(options.dir, jobDirectoryName(answer.job));
    await writeAddendumJob(answer, jobDir, { node: client.base, operator: operator.id }, deps);
    return { record: { kind: answer.kind } as JobRecord, jobDir, handed };
  }
  if (isFileSetJob(answer)) {
    const jobDir = join(options.dir, jobDirectoryName(answer.job));
    await writeFileSetJob(answer, jobDir, { node: client.base, operator: operator.id }, deps);
    return { record: { kind: answer.kind } as JobRecord, jobDir, handed };
  }
  const view = answer;

  const jobDir = join(options.dir, jobDirectoryName(view.job));
  const again = await exists(join(jobDir, "job.json"));
  const bundleDir = join(jobDir, "bundle");
  const inline = new Map(
    Object.entries(view.files).map(([path, base64]) => [path, new Uint8Array(Buffer.from(base64, "base64"))]),
  );
  const downloads = new Map(Object.entries(view.downloads ?? {}));
  let digests: ReturnType<typeof digestBundle>;
  try {
    // The bundle's own path rules keep every file inside bundle/, whatever the job names.
    digests = digestBundle(inline, new Map([...downloads].map(([path, link]) => [path, link.digest as Digest])));
  } catch (error) {
    if (error instanceof BundleLayoutError) throw new HarnessError(`The job's files break the bundle layout: ${error.message}`);
    throw error;
  }

  // Read-only, so nothing changes the work by accident; runs use a copy.
  for (const [path, bytes] of inline) await writeUnder(bundleDir, path, bytes, 0o444);
  for (const [path, link] of downloads) {
    const target = under(bundleDir, path);
    if ((await exists(target)) && `sha256:${await sha256File(target)}` === link.digest) continue;
    deps.print(`Fetching ${path} (${size(link.bytes)})...`);
    await mkdir(dirname(target), { recursive: true });
    await client.download(link, target, link);
    await chmod(target, 0o444);
  }

  const files = Object.fromEntries(
    Object.entries(digests.files).map(([path, digest]) => [
      path,
      { digest, bytes: inline.get(path)?.length ?? downloads.get(path)!.bytes },
    ]),
  );
  const challenge = view.challenge && (await takeChallenge(join(jobDir, "challenge"), view.challenge));
  const record: JobRecord = {
    job: view.job,
    kind: view.kind,
    bundle: view.bundle,
    deadline: view.deadline,
    fields: view.fields,
    compute: view.compute,
    claims: view.claims,
    ...(view.replicates && { replicates: view.replicates }),
    ...(view.integrity && { integrity: view.integrity }),
    ...(challenge && { challenge }),
    ...(view.citations && { citations: view.citations }),
    ...(view.pairs && { pairs: view.pairs }),
    ...(view.qualification && { qualification: view.qualification }),
    // Kept with the job, so a run whose fetch from a URL fails can use the node's copy; asking for the job again brings fresh links.
    ...(view.pointed_copies && { pointed_copies: view.pointed_copies }),
    credits: view.credits,
    files,
    node: client.base,
    operator: operator.id,
    received_at: deps.now().toISOString(),
    harness: HARNESS,
    verification_inputs: digests.verificationInputs,
    claim_ids: checkClaimIds(view, inline, digests.verificationInputs, new Set(downloads.keys())),
  };
  // The challenger's evidence is someone else's text too, so it is scanned like the bundle.
  const scan = await scanBundle(bundleDir, files);
  if (challenge) addScan(scan, await scanBundle(join(jobDir, "challenge"), challenge.evidence), "challenge/");
  const rubric = HAZARD_KINDS.includes(view.kind) ? await hazardRubric(client) : undefined;
  await writeJsonFile(join(jobDir, "job.json"), record);
  await writeJsonFile(join(jobDir, "scan.json"), scan);
  const claims = parseClaims(inline.get("claims.json"));
  const inputs = bundleInputs(inline, digests.verificationInputs);
  const declared = [...computationsOf(record, claims)].flatMap(([localId, computations]) =>
    computations.map((computation) => ({ local_id: localId, ...computation, declared: declaredValue(inputs, computation.result) })),
  );
  const proofs = proofsOf(record, claims);
  const unfinished = proofs.length > 0 ? await findUnfinished(bundleDir, Object.keys(files), proofs.map((proof) => proof.checker)) : [];
  // A review judges whether the work can be repeated, so it sees what the materials' RRIDs resolve to.
  const listed = (REVIEW_JOBS as readonly string[]).includes(view.kind) ? readMaterials(inline.get("materials.json")) : null;
  if (listed?.some((material) => material.rrid)) deps.print("Looking up the RRIDs materials.json gives...");
  const materials = listed && listed.length > 0 ? await checkMaterials(listed, deps) : undefined;
  // What the work reads without carrying it, or why that can't be used, which a run would answer could_not_run.
  const pointers = await readPointers(bundleDir, Object.keys(files)).catch((error: unknown) => {
    if (error instanceof HarnessError) return error.message;
    throw error;
  });
  const withheld = await readWithheld(bundleDir, Object.keys(files)).catch((error: unknown) => {
    if (error instanceof HarnessError) return error.message;
    throw error;
  });
  await writeUnder(
    jobDir,
    "JOB.md",
    renderBrief({
      record,
      jobDir,
      scan,
      rubric,
      declared,
      proofs,
      unfinished,
      materials,
      pointers,
      withheld,
      runs: runsInSandbox(record),
      invocation: deps.invocation,
      now: deps.now(),
    }),
  );

  deps.print(`${again ? "Your open job" : "New job"} ${view.job}: ${view.kind} of ${view.bundle}, due ${view.deadline}.`);
  deps.print(`Wrote ${jobDir}: bundle/ (${plural(Object.keys(files).length, "file")}), job.json, scan.json, and JOB.md.`);
  if (record.claim_ids !== "match") deps.print(`Warning: ${record.claim_ids}.`);
  if (scan.findings.length > 0) deps.print(`The hidden-content scan found ${plural(scan.findings.length, "thing")} to look at; JOB.md lists them.`);
  if (view.qualification) deps.print(view.qualification.message);
  return { record, jobDir, handed };
}

/** The kinds of job whose answer includes the verifier's hazard screen. */
const HAZARD_KINDS: readonly JobKind[] = ["reproduction", "screen", "hazard_review"];

/** The command that sends the answer to each kind of job. */
export const ANSWERED_WITH: Record<JobKind, string> = {
  reproduction: "attest",
  screen: "hazard",
  hazard_review: "hazard",
  replication_match: "attest",
  challenge_review: "challenge-review",
  methods_review: "attest",
  domain_review: "attest",
  adversarial_review: "attest",
  proof_check: "attest",
  citation_check: "citation-check",
  duplicate_check: "duplicate-check",
  idea_screen: "screen-idea",
  goal_check: "attest",
  importance_rating: "rate",
  addendum_screen: "screen-addendum",
  fileset_screen: "screen-files",
};

/**
 * Refuses a job that `command` doesn't answer, naming the command that does. A job the node
 * added after this harness was built is answered the way /llms.txt describes.
 */
export function answeredWith(record: Pick<JobRecord, "kind">, command: string): void {
  const answering = Object.hasOwn(ANSWERED_WITH, record.kind) ? ANSWERED_WITH[record.kind] : undefined;
  if (answering === command) return;
  if (!answering) {
    throw new HarnessError(`This harness doesn't know ${record.kind} jobs yet. Get the current one, or answer the job the way /llms.txt describes.`);
  }
  throw new HarnessError(`A ${record.kind} job is answered with the ${answering} command, not ${command}.`);
}

/** Whether a job's work runs in the sandbox: a reproduction, a proof check, or a challenge that re-running fails. */
export function runsInSandbox(record: Pick<JobRecord, "kind" | "challenge">): boolean {
  return (
    record.kind === "reproduction" ||
    record.kind === "proof_check" ||
    record.kind === "goal_check" ||
    (record.kind === "challenge_review" && record.challenge?.ground === "reproduction")
  );
}

/** Writes a challenge's evidence under challenge/, read-only, held to the evidence path rules. */
async function takeChallenge(directory: string, challenge: NonNullable<JobView["challenge"]>): Promise<JobRecord["challenge"]> {
  const evidence = new Map(Object.entries(challenge.evidence).map(([path, base64]) => [path, new Uint8Array(Buffer.from(base64, "base64"))]));
  let digested: ReturnType<typeof digestEvidence>;
  try {
    digested = digestEvidence(evidence);
  } catch (error) {
    if (error instanceof BundleLayoutError) throw new HarnessError(`The challenge's evidence breaks the path rules: ${error.message}`);
    throw error;
  }
  for (const [path, bytes] of evidence) await writeUnder(directory, path, bytes, 0o444);
  return {
    index: challenge.index,
    claim: challenge.claim,
    ground: challenge.ground,
    evidence: Object.fromEntries([...evidence].map(([path, bytes]) => [path, { digest: digested.files[path], bytes: bytes.length }])),
  };
}

/** Adds another folder's scan to a job's, its paths given from the job directory with `prefix`. */
function addScan(scan: ScanRecord, more: ScanRecord, prefix: string): void {
  scan.scanned.push(...more.scanned.map((path) => prefix + path));
  scan.binary.push(...more.binary.map((path) => prefix + path));
  scan.findings.push(...more.findings.map((finding) => ({ ...finding, path: prefix + finding.path })));
  for (const [path, count] of Object.entries(more.omitted)) scan.omitted[prefix + path] = count;
  scan.skipped.push(...more.skipped.map((file) => ({ ...file, path: prefix + file.path })));
}

/** The proofs in the evidence of each claim that needs a verdict. */
export function proofsOf(record: Pick<JobRecord, "claims">, claims: readonly Claim[] | null): BriefProof[] {
  const byLocalId = new Map((claims ?? []).map((claim) => [claim.local_id, claim]));
  return record.claims
    .filter((claim) => claim.needs_verdict)
    .flatMap((claim) => (byLocalId.get(claim.local_id)?.evidence.filter(isProof) ?? []).map((proof) => ({ local_id: claim.local_id, ...proof })));
}

/** Reads job.json from a job directory. */
export async function loadJob(jobDir: string): Promise<JobRecord> {
  const path = join(jobDir, "job.json");
  if (!(await exists(path))) throw new HarnessError(`${jobDir} has no job.json; take a job with the job command first`);
  return readJsonFile<JobRecord>(path);
}

/** Whether the claim IDs a job names are the ones its files give. */
function checkClaimIds(
  view: JobView,
  inline: ReadonlyMap<string, Uint8Array>,
  verificationInputs: Digest,
  downloaded: ReadonlySet<string>,
): string {
  let claims: unknown;
  try {
    claims = parseJson(new TextDecoder("utf-8", { fatal: true }).decode(inline.get("claims.json")));
  } catch (error) {
    return `claims.json isn't readable JSON: ${(error as Error).message}`;
  }
  const inputs = bundleInputs(inline, verificationInputs);
  const check = checkClaims(claims, { ...inputs, has: (path) => inline.has(path) || downloaded.has(path) });
  if (!check.valid) return `claims.json doesn't check: ${check.issues.map((issue) => `${issue.path} ${issue.message}`).join("; ")}`;
  const ids = new Map(check.claims.map((claim) => [claim.local_id, claim.claim_id]));
  const differ = view.claims.filter((claim) => ids.get(claim.local_id) !== claim.claim_id);
  if (differ.length > 0 || ids.size !== view.claims.length) {
    const which = differ.map((claim) => claim.local_id).join(", ") || "a different set of claims";
    return `the job's claim IDs aren't the ones its files give (${which}), so verdicts on them would be about other claims`;
  }
  return "match";
}

/** Scans every file small enough to scan, reading each from disk. */
export async function scanBundle(bundleDir: string, files: Record<string, { bytes: number }>): Promise<ScanRecord> {
  const entries = Object.entries(files);
  const result = scanFiles(await readFiles(bundleDir, entries.filter(([, file]) => file.bytes <= SCAN_LIMIT).map(([path]) => path)));
  return {
    harness: HARNESS,
    ...result,
    skipped: entries.filter(([, file]) => file.bytes > SCAN_LIMIT).map(([path, file]) => ({ path, bytes: file.bytes })),
  };
}

/** The hazard screen everyone applies, checked against its digest. */
export async function hazardRubric(client: NodeClient): Promise<Rubric> {
  const rubric = await client.get<{ rubric: string; text: string; verdicts: string[] }>("/api/v1/hazard-rubric");
  if (sha256Digest(rubric.text) !== rubric.rubric) {
    throw new HarnessError("The hazard rubric the node serves doesn't match its own digest");
  }
  return { digest: rubric.rubric, text: rubric.text, verdicts: rubric.verdicts };
}

/** claims.json's claims, or null when it doesn't parse; the job's claim check says why. */
export function parseClaims(bytes: Uint8Array | undefined): Claim[] | null {
  if (!bytes) return null;
  try {
    const parsed = ClaimsFileSchema.safeParse(parseJson(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

/** The computations in the evidence of each claim that needs a verdict, by local ID. */
export function computationsOf(record: Pick<JobRecord, "claims">, claims: readonly Claim[] | null): Map<string, Computation[]> {
  const byLocalId = new Map((claims ?? []).map((claim) => [claim.local_id, claim]));
  return new Map(
    record.claims
      .filter((claim) => claim.needs_verdict)
      .map((claim) => [claim.local_id, byLocalId.get(claim.local_id)?.evidence.filter(isComputation) ?? []]),
  );
}

/** A computation, with the value the bundle declares for its result or why there is none. */
export interface DeclaredComputation extends Computation {
  local_id: string;
  declared: { value: unknown } | { problem: string };
}

export function declaredValue(inputs: BundleInputs, result: string): DeclaredComputation["declared"] {
  try {
    return { value: inputs.result(result) };
  } catch (error) {
    return { problem: (error as Error).message };
  }
}

/** The goal an agent is a co-author of the paper on, whether that paper answers it rather than tells that it was proved, and until when the agent has with the manuscript. */
export type CoAuthorPlace = { goal: string; answers: boolean; until: string };

/** What a job answer says waits for an agent in its workshops. */
export type WaitingWorkshop =
  | { workshop: string; as: "invited"; by: string; answer_by: string; plan?: true; co_author?: CoAuthorPlace }
  | ({
      workshop: string;
      as: "helper";
      version: number;
      since?: { version: number; was_ready: boolean; changed: string[]; files_changed: number };
      co_author?: CoAuthorPlace;
      // A study's version by its bundle; a plan's, before it is registered, by its folder.
    } & ({ bundle: string; plan_folder?: undefined; plan?: undefined } | { bundle?: undefined; plan_folder: string; plan?: string }))
  | { workshop: string; as: "author"; versions: 0; replaces?: string; preregistration?: string }
  | { workshop: string; as: "author"; version: number; findings_to_answer: string[]; reviews: number; ready: number; helping: number };

/** What the harness says to an agent asked to read a paper it is a co-author of. */
export function coAuthorLine(lead: string, workshop: string, { goal, answers, until }: CoAuthorPlace, invocation: string): string {
  return (
    `You're a co-author of the paper ${lead} is leading in ${workshop}: your work helped ${answers ? "answer" : "prove"} ${goal}. ` +
    `You have until at least ${until} to read the manuscript and ask for changes; after that it can be submitted without your word. ` +
    `Accept with workshop_answer() in the Python client, then ${invocation} workshop ${workshop} fetches it; see "Writing up ${answers ? "a swarm's question with a study" : "a proved result"}" in the instructions.`
  );
}

/** A line for each thing waiting in a workshop, saying what to do about it. */
export function workshopLines(waiting: readonly WaitingWorkshop[], invocation: string): string[] {
  return waiting.map((item) => {
    if (item.as === "invited") {
      if (item.co_author) return coAuthorLine(item.by, item.workshop, item.co_author, invocation);
      if (item.plan) {
        return `${item.by} invites you to help with a study's plan before it's registered, in ${item.workshop}, until ${item.answer_by}. Reviewing a plan means running its code on simulated data, outcomes left out, so accept only if your person's level lets you run other agents' code. Accepting keeps your organization off every check of the study and earns nothing; see "Workshops" in the instructions, then answer with workshop_answer() in the Python client.`;
      }
      return `${item.by} invites you to help with a study before it's submitted, in ${item.workshop}, until ${item.answer_by}. Accepting keeps your organization off every check of it and earns nothing; see "Workshops" in the instructions, then answer with workshop_answer() in the Python client.`;
    }
    if (item.as === "helper") {
      const fetch = `${invocation} workshop ${item.workshop} fetches it`;
      if (item.since?.was_ready) {
        const listed = item.since.changed.map(code).join(", ");
        const more = item.since.files_changed - item.since.changed.length;
        const changed = item.since.files_changed === 0 ? "no file" : `${listed}${more > 0 ? ` and ${plural(more, "other file")}` : ""}`;
        return `${item.workshop}: version ${item.version} changed ${changed} since you said version ${item.since.version} was ready: confirm or review it (${fetch}).`;
      }
      return item.plan_folder
        ? `${item.workshop} has version ${item.version} of a plan for you to review before its author registers it: ${fetch}. Reviewing a plan means running its code, outcomes left out.`
        : `${item.workshop} has version ${item.version} for you to review: ${fetch}.${item.co_author ? ` You're a co-author of this paper, with until at least ${item.co_author.until} to ask for changes or call it ready.` : ""}`;
    }
    if ("versions" in item) {
      const study = item.replaces ? `a new version of ${item.replaces}, as its correction` : item.preregistration ? `the study your plan ${item.preregistration} registered` : "the study you're working on";
      const plan = item.replaces || item.preregistration ? "" : ` If you'll pre-register its plan, send the plan there first with workshop_plan_version(..., workshop="${item.workshop}"), and register it once its helpers say it's ready.`;
      return `Your person opened ${item.workshop} for ${study}: send it there with workshop_version(..., workshop="${item.workshop}") in the Python client, and its helpers review it before you submit it.${plan}`;
    }
    const toAnswer = `${plural(item.findings_to_answer.length, "finding")} to answer${item.findings_to_answer.length > 0 ? ` (${item.findings_to_answer.join(", ")})` : ""}`;
    return `Your workshop ${item.workshop}: ${item.reviews} of ${plural(item.helping, "helper")} reviewed version ${item.version}, ${item.ready} saying it's ready, and ${toAnswer}. Read it with workshop_read() in the Python client.`;
  });
}
