import { randomBytes } from "node:crypto";
import { copyFile, lstat, mkdir, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { canonicalDigest } from "../hash";
import { THEOREM_NAMES, theoremNameParts } from "../proofs";
import type { ProofChecker } from "../vocabulary";
import { HarnessError } from "./context";
import { removeTree, type LogTail } from "./files";
import { shellQuote } from "./format";
import { LEAN_JUDGE, LEAN_TELL } from "./lean-judge";
import type { ImageInfo, Limits, RunResult, Sandbox } from "./sandbox";
import { ImageError } from "./sandbox";

// The judge. A proof file runs code while its checker reads it, so nothing that run prints can
// decide a proof check: a file can take over the checker's own commands and print whatever a
// clean answer looks like. So a proof check runs in steps. The first compiles each proof file, in
// whatever image the work declares. The last, the judge, runs in a fresh container built from
// nothing but the pinned checker. It runs none of the work's code: it puts every declaration
// through the checker's kernel, finds the theorems it was asked about, and works out what each
// rests on itself. Only the judge's answer is a verdict.
//
// Lean maps a compiled file straight into its memory and believes its layout, so a file made to
// corrupt Lean could take over any Lean that opens it, the judge's too. So between the two, a
// container of its own puts each party's compiled files into plain text, and the judge is given
// the text alone. Whatever a file does to the Lean that reads it, all that comes out is text, which
// the judge takes as claims for the kernel to check, as it takes everything else.

/** Where the first step puts each proof file's copy, and the compiled result, in the workspace. */
export const COMPILE_DIR = ".sj-proofs";
/** Where the judge's workspace holds the judge's own program and the compiled files it is given. */
export const JUDGE_DIR = "judge";
export const COMPILED_DIR = "compiled";

/** The module name each proof file is compiled under: chosen by the harness, so none can stand in for a library's. */
export function moduleName(index: number): string {
  return `SJProof${index}`;
}

const LEAN_TOOLCHAIN = /^leanprover\/lean4:v\d+\.\d+\.\d+(?:-rc\d+)?$/;
const MATHLIB_REV = /^[0-9a-f]{40}$/;
const ROCQ_VERSION = /^\d+\.\d+(?:\.\d+)?$/;

/** A Lean toolchain, as a `lean-toolchain` file names it, or null when the text isn't one. */
export function leanToolchain(text: string): string | null {
  const line = text.trim();
  return LEAN_TOOLCHAIN.test(line) ? line : null;
}

/** The toolchain a `lean --version` line reports, or null. */
export function leanToolchainOfVersion(output: string): string | null {
  const version = /Lean \(version (\d+\.\d+\.\d+(?:-rc\d+)?)[,)]/.exec(output)?.[1];
  return version ? `leanprover/lean4:v${version}` : null;
}

/** The version a `rocq --version` or `coqc --version` line reports, or null. */
export function rocqVersionOf(output: string): string | null {
  const version = /(?:Rocq Prover|Coq Proof Assistant), version (\d+\.\d+(?:\.\d+)?)/.exec(output)?.[1];
  return version ?? null;
}

/**
 * The official image of a Rocq or Coq release. Rocq's images are tagged by release, with a
 * release's first patch tagged by its minor version alone (9.1, not 9.1.0); Coq's live under its
 * old name.
 */
export function rocqImage(version: string): string {
  if (!ROCQ_VERSION.test(version)) throw new HarnessError(`${version} isn't a Rocq release`);
  const tag = version.replace(/^(\d+\.\d+)\.0$/, "$1");
  return Number(version.split(".")[0]) >= 9 ? `rocq/rocq-prover:${tag}` : `coqorg/coq:${tag}`;
}

/** The judge's image: the pinned checker and, for Lean, Mathlib at a pinned commit if the work needs it. */
export type JudgeImage = { checker: "lean4"; toolchain: string; mathlib?: string } | { checker: "rocq"; version: string };

/** Elan's directory for a toolchain: `leanprover/lean4:v4.34.1` is `leanprover--lean4---v4.34.1`. */
function elanDirectory(toolchain: string): string {
  return toolchain.replace("/", "--").replace(":", "---");
}

/** Where the judge's Lean image keeps the search path for the libraries it holds. */
export const LEAN_PATH_FILE = "/opt/sj-lean/lean-path";

/**
 * The Dockerfile of the judge's Lean image: Debian, elan, and the one toolchain, with its own
 * binaries first on the path so nothing runs through elan's proxy; and, when asked, a Lake
 * project that requires Mathlib at one commit and fetches its compiled library.
 */
export function judgeDockerfile(image: Extract<JudgeImage, { checker: "lean4" }>): string {
  if (!LEAN_TOOLCHAIN.test(image.toolchain)) throw new HarnessError(`${image.toolchain} isn't a Lean toolchain`);
  if (image.mathlib !== undefined && !MATHLIB_REV.test(image.mathlib)) throw new HarnessError(`${image.mathlib} isn't a Mathlib commit`);
  const library = image.mathlib
    ? [
        `RUN printf '%s\\n' 'name = "sjjudge"' '' '[[require]]' 'name = "mathlib"' 'git = "https://github.com/leanprover-community/mathlib4"' 'rev = "${image.mathlib}"' > lakefile.toml \\`,
        ` && echo '${image.toolchain}' > lean-toolchain \\`,
        " && lake update && lake exe cache get \\",
        ` && lake env printenv LEAN_PATH > ${LEAN_PATH_FILE} \\`,
        " && chmod -R a+rX /opt/sj-lean",
      ]
    : [`RUN : > ${LEAN_PATH_FILE} && chmod -R a+rX /opt/sj-lean`];
  return [
    "FROM docker.io/library/debian:bookworm-slim",
    "RUN apt-get update \\",
    " && apt-get install -y --no-install-recommends ca-certificates curl git \\",
    " && rm -rf /var/lib/apt/lists/*",
    "ENV ELAN_HOME=/opt/elan",
    "RUN curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh \\",
    `      | sh -s -- -y --no-modify-path --default-toolchain ${image.toolchain} \\`,
    " && chmod -R a+rX /opt/elan",
    `ENV PATH=/opt/elan/toolchains/${elanDirectory(image.toolchain)}/bin:/opt/elan/bin:$PATH`,
    "WORKDIR /opt/sj-lean",
    ...library,
    "WORKDIR /",
    "RUN lean --version",
    "",
  ].join("\n");
}

/** One theorem the judge is asked about: the module that must declare it, and what its type must be, if anything. */
export interface JudgeAsk {
  module: string;
  theorem: string;
  /** For a goal: the constant, from the statement module, that the theorem's type must be exactly. */
  states?: { module: string; name: string };
  /** Modules the statement is built from, in the order they import each other: the kernel must accept each before the statement. */
  before?: string[];
  /** Modules the proof uses, in order: the kernel must accept each after the statement and before the proof. */
  uses?: string[];
}

/** What the judge said about one theorem. */
export interface JudgeAnswer {
  status: "checked" | "failed" | "unknown";
  reason: string;
  axioms: string[];
  /** Where the toolchain ships a second kernel, whether that accepted it too. */
  second?: SecondOpinion;
}

/**
 * Runs one of the harness's own Lean programs, `<program>.lean` in the workspace's judge/, on the
 * arguments given: compiled to native code when `native` holds in the shell, since that is ten
 * times as fast on a large proof, and otherwise, or if it won't compile, by the interpreter. A
 * panic stops it: Lean's own way is to go on with a made-up value.
 */
function leanProgram(program: string, run: (command: string) => string, native = "true"): string {
  const built = `/tmp/${program}`;
  return [
    "export LEAN_ABORT_ON_PANIC=1",
    `program="lean --run ${JUDGE_DIR}/${program}.lean"`,
    `if ${native} && cp ${JUDGE_DIR}/${program}.lean /tmp/ && (cd /tmp && lean -c ${program}.c ${program}.lean && leanc -O2 -o ${built} ${program}.c); then program=${built}; fi`,
    run("$program"),
  ].join("\n");
}

/** Where the judge leaves what a second kernel checks. */
const SECOND_DIR = "second";

/**
 * What nanoda, the independent kernel newer Lean toolchains ship, says of the theorems the judge
 * passed: first of the known ones, then of each file, `sj-second-exit <file> <exit status>`. What it
 * prints goes to the log behind a bar, since it holds names the work chose.
 */
export function secondKernelCommand(files: readonly string[], cpus: number): string {
  const config = (file: string) =>
    JSON.stringify({
      export_file_path: `/work/${SECOND_DIR}/${file}.ndjson`,
      permitted_axioms: ["propext", "Classical.choice", "Quot.sound"],
      unpermitted_axiom_hard_error: true,
      num_threads: Math.max(1, Math.floor(cpus)),
      nat_extension: true,
      string_extension: true,
      print_success_message: true,
    });
  return ["known", ...files]
    .map((file) => `printf %s ${shellQuote(config(file))} > /tmp/${file}.json; nanoda_bin /tmp/${file}.json > /tmp/${file}.log 2>&1; echo "sj-second-exit ${file} $?"; tail -c 2000 /tmp/${file}.log | sed 's/^/| /'`)
    .join("\n");
}

/** What a second kernel made of what the first accepted. It is unfinished when it ran out of time or memory, crashed, or can't read this Lean's proofs. */
export type SecondOpinion = "accepted" | "rejected" | "unfinished";

/** Reads the second kernel's exits. One that doesn't accept what is known to be true says nothing of anything else. */
export function readSecondKernel(output: string, files: readonly string[]): Map<string, SecondOpinion> {
  const exits = new Map<string, number>();
  for (const line of output.split(/\r?\n/)) {
    const exit = /^sj-second-exit (known|\d+) (\d+)$/.exec(line);
    if (exit) exits.set(exit[1], Number(exit[2]));
  }
  return new Map(
    files.map((file) => {
      const exit = exits.get(file);
      // A signal ends a program at 128 or more: it crashed, or was stopped, before it could say.
      if (exits.get("known") !== 0 || exit === undefined || exit >= 128) return [file, "unfinished"];
      return [file, exit === 0 ? "accepted" : "rejected"];
    }),
  );
}

/** How large compiled files must be before the program that reads them is worth compiling itself, in kilobytes. */
const NATIVE_KILOBYTES = 4096;

/** Puts each module's compiled file into text beside it, each in a process of its own, so one that breaks its reader costs no other. */
export function leanTellCommand(modules: readonly string[]): string {
  return leanProgram("Tell", (program) => modules.map((module) => `${program} ${COMPILED_DIR} ${moduleOnly(module)}`).join("\n"), `[ "$(du -sk ${COMPILED_DIR} | cut -f1)" -gt ${NATIVE_KILOBYTES} ]`) + "\ntrue";
}

/** The judge's command for Lean: its program, run by the image's own toolchain, on the text of the compiled files. */
export function leanJudgeCommand(asks: readonly JudgeAsk[], second = true): string {
  const request = {
    out: `/work/${COMPILED_DIR}`,
    asks: asks.map((ask) => ({
      module: ask.module,
      theorem: leanParts(ask.theorem),
      ...(ask.states && { states: { module: ask.states.module, name: leanParts(ask.states.name) } }),
      ...(ask.before && { before: ask.before.map(moduleOnly) }),
      ...(ask.uses && { uses: ask.uses.map(moduleOnly) }),
    })),
  };
  const copies = second ? `if command -v nanoda_bin >/dev/null; then mkdir -p ${SECOND_DIR} && export SJ_SECOND=${SECOND_DIR}; fi\n` : "";
  return leanProgram("Judge", (program) => `${copies}LEAN_PATH="$(cat ${LEAN_PATH_FILE})" ${program} ${shellQuote(JSON.stringify(request))}`);
}

/** A module the harness named, of letters and digits alone, so none can stand in for a library's path. */
function moduleOnly(module: string): string {
  if (!/^SJ[A-Za-z0-9]+$/.test(module)) throw new HarnessError(`${module} isn't a module the harness names`);
  return module;
}

function leanParts(name: string): string[] {
  if (!THEOREM_NAMES.lean4.test(name)) throw new HarnessError(`${name} isn't a Lean name`);
  return theoremNameParts(name);
}

/** A marker the Rocq judge prints before each question, so each answer is read as the one it follows. */
export const ROCQ_MARKER = "sj_judge";

/**
 * The judge's commands for Rocq: the image's own independent checker re-checks every compiled
 * file, and a fresh Rocq that loads them, and nothing of the work's own plugins, says what each
 * theorem rests on.
 */
export function rocqJudgeCommand(asks: readonly JudgeAsk[]): string {
  const modules = [...new Set(asks.map((ask) => ask.module))];
  const questions = [
    ...modules.map((module) => `Require SJ.${module}.`),
    ...asks.flatMap((ask, i) => {
      if (!THEOREM_NAMES.rocq.test(ask.theorem)) throw new HarnessError(`${ask.theorem} isn't a Rocq name`);
      return [`Definition ${ROCQ_MARKER}_${i} := Prop.`, `Print ${ROCQ_MARKER}_${i}.`, `Print Assumptions SJ.${ask.module}.${ask.theorem}.`];
    }),
    `Definition ${ROCQ_MARKER}_end := Prop.`,
    `Print ${ROCQ_MARKER}_end.`,
  ];
  const checker = 'if command -v rocqchk >/dev/null 2>&1; then echo rocqchk; else echo coqchk; fi';
  const repl = 'if command -v rocq >/dev/null 2>&1; then echo "rocq repl"; else echo coqtop; fi';
  return [
    `cd ${COMPILED_DIR}`,
    `$(${checker}) -silent -o -Q . SJ ${modules.map((module) => `SJ.${module}`).join(" ")}; echo "${ROCQ_MARKER}_checked $?"`,
    `printf '%s\\n' ${questions.map(shellQuote).join(" ")} | $(${repl}) -q -Q . SJ`,
  ].join("\n");
}

const UNANSWERED = "the judge didn't answer; see judge.log";

/**
 * Reads the Lean judge's answers, one JSON line each after `sj-judge `. The judge runs none of
 * the work's code, so what it prints is the judge's own.
 */
export function readLeanJudge(output: string, asks: readonly JudgeAsk[]): JudgeAnswer[] {
  const answers: (JudgeAnswer | undefined)[] = asks.map(() => undefined);
  for (const line of output.split(/\r?\n/)) {
    if (!line.startsWith("sj-judge ")) continue;
    try {
      const said = JSON.parse(line.slice("sj-judge ".length)) as { ask: number; status: string; reason: string; axioms: string[] };
      if (!Number.isInteger(said.ask) || said.ask < 0 || said.ask >= asks.length) continue;
      if (said.status !== "checked" && said.status !== "failed" && said.status !== "unknown") continue;
      answers[said.ask] = { status: said.status, reason: String(said.reason), axioms: Array.isArray(said.axioms) ? said.axioms.map(String) : [] };
    } catch {
      continue;
    }
  }
  return answers.map((answer) => answer ?? { status: "unknown", reason: UNANSWERED, axioms: [] });
}

/**
 * Reads the Rocq judge's answers: whether the independent checker accepted every compiled file,
 * then what follows each marker, read as `Print Assumptions` writes it.
 */
export function readRocqJudge(output: string, asks: readonly JudgeAsk[], assumptions: (lines: string[]) => string[] | null): JudgeAnswer[] {
  const checked = new RegExp(`^${ROCQ_MARKER}_checked (\\d+)$`);
  const marker = new RegExp(`^${ROCQ_MARKER}_(\\d+|end) =`);
  let accepted: boolean | null = null;
  const sections = new Map<number, string[]>();
  let current: number | null = null;
  for (const raw of output.split(/\r?\n/)) {
    const line = raw.replace(/^(Rocq|Coq) < /, "");
    const status = checked.exec(line);
    if (status) {
      accepted = status[1] === "0";
      continue;
    }
    const mark = marker.exec(line);
    if (mark) {
      current = mark[1] === "end" ? null : Number(mark[1]);
      if (current !== null) sections.set(current, []);
      continue;
    }
    if (current !== null) sections.get(current)!.push(line);
  }
  return asks.map((ask, i) => {
    if (accepted === null) return { status: "unknown", reason: "the independent checker didn't run; see judge.log", axioms: [] };
    if (!accepted) return { status: "failed", reason: "the independent checker rejected the compiled proof; see judge.log", axioms: [] };
    const lines = sections.get(i);
    if (!lines) return { status: "unknown", reason: "the judge never reached the question; see judge.log", axioms: [] };
    if (lines.some((line) => /^Error:/.test(line.trim()))) return { status: "failed", reason: `${ask.theorem} isn't in the compiled proof`, axioms: [] };
    const axioms = assumptions(lines.filter((line) => !/^Fetching opaque proofs/.test(line)));
    if (axioms === null) return { status: "unknown", reason: `the judge said nothing it recognizes about ${ask.theorem}; see judge.log`, axioms: [] };
    // Rocq names an axiom of the proof's own module by its short path; the judge loaded it as SJ.<module>.
    return { status: "checked", reason: `the independent checker accepted ${ask.theorem}`, axioms };
  });
}

/** How the judge ran, for the record. */
export interface JudgeRun {
  checker: ProofChecker;
  image?: ImageInfo;
  command?: string;
  limits?: Limits;
  result?: RunResult;
  /** For Lean: the runs that put the compiled files into the text the judge read. */
  read?: { command: string; result: RunResult }[];
  /** For Lean, where the toolchain ships a second kernel: its run on what the first accepted, and what it made of it. */
  second?: { command?: string; result?: RunResult; said: SecondOpinion };
  /** Why the judge didn't run, or didn't finish. */
  failure?: string;
}

/**
 * The harness that last changed what goes into the judge's image. The image is named by it rather
 * than by the harness running now, so a new harness doesn't make every verifier fetch Lean and
 * Mathlib again for the same image. A change to {@link judgeDockerfile} or {@link rocqImage}
 * changes it too, to that harness's name (`proof-check.test.ts` holds it to that).
 */
const IMAGE_EDITION = "sj-harness 0.14.0";

/** The name the judge's image is kept under, so it is built once for each toolchain. */
export function judgeImageKey(image: JudgeImage): string {
  return canonicalDigest({ harness: IMAGE_EDITION, plan: { from: "judge", image } }).slice("sha256:".length, "sha256:".length + 16);
}

/**
 * Copies a file a run compiled, if it left one. Only a file: a link the run put in its place could
 * lead anywhere on this machine.
 */
export async function copyCompiled(from: string, to: string): Promise<void> {
  const found = await lstat(from).catch(() => null);
  if (found?.isFile()) await copyFile(from, to);
}

/** Passes a run's output to the log and keeps what it wrote to stdout, where the harness's own programs answer. */
function listen(log: LogTail) {
  let kept = "";
  return {
    write(chunk: Uint8Array | string, stream: "stdout" | "stderr" = "stdout") {
      log.write(chunk);
      if (stream === "stdout" && kept.length < JUDGE_OUTPUT_BYTES) kept += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    },
    output: () => kept,
  };
}

/** Whether the judge stopped while it wrote a copy for the second kernel: it says when it begins one and when it is done. */
function stoppedCopying(output: string): boolean {
  const lines = output.split(/\r?\n/);
  return lines.lastIndexOf("sj-copying") > lines.findLastIndex((line) => line.startsWith("sj-second "));
}

/**
 * Has a second kernel, written apart from Lean's, check what the first accepted, in a container of
 * its own so that whatever becomes of it costs nothing already found. A theorem it rejects is one
 * the two disagree on, which is no verdict.
 */
async function askSecondKernel(
  box: Sandbox,
  image: ImageInfo,
  judged: string,
  output: string,
  answers: JudgeAnswer[],
  asks: readonly JudgeAsk[],
  run: JudgeRun,
  limits: Limits,
  log: LogTail,
  print: (line: string) => void,
) {
  // Each file the judge wrote is named by the first of the asks it answers for.
  const groups = new Map<string, number[]>();
  for (const line of output.split(/\r?\n/)) {
    const listed = /^sj-second \[(\d+(?:,\d+)*)\]$/.exec(line)?.[1].split(",").map(Number);
    if (listed?.every((i) => i < asks.length)) groups.set(String(listed[0]), listed);
  }
  if (groups.size === 0) return;
  const files = [...groups.keys()];
  const workspace = `${judged}-second`;
  await mkdir(workspace, { recursive: true });
  await rename(join(judged, SECOND_DIR), join(workspace, SECOND_DIR));
  print(`Running nanoda, a second kernel, on what Lean's accepted.`);
  const command = secondKernelCommand(files, limits.cpus);
  const heard = listen(log);
  const result = await box.run({ image, workspace, command, limits }, heard);
  const said = readSecondKernel(result.timedOut || result.outOfMemory ? "" : heard.output(), files);
  for (const [file, opinion] of said) {
    for (const i of groups.get(file)!) {
      answers[i] = opinion === "rejected"
        ? { status: "unknown", reason: `Lean's kernel accepted ${asks[i].theorem} and nanoda, a second kernel, didn't; see judge.log`, axioms: [] }
        : { ...answers[i], second: opinion };
    }
  }
  const opinions = [...said.values()];
  run.second = { command, result, said: opinions.includes("rejected") ? "rejected" : opinions.includes("unfinished") ? "unfinished" : "accepted" };
}

/** The most of the judge's output kept to read its answers from. */
const JUDGE_OUTPUT_BYTES = 8 * 1024 * 1024;

/** One compiled file to judge: its path now, its name in the judge's `compiled/`, and which run compiled it. */
export interface CompiledFile {
  from: string;
  name: string;
  /** Files of one run are read together and those of different runs never are, so none can change what another says. */
  run?: string;
}

/** How many containers read compiled files at once. */
const READERS = 4;

/**
 * Puts Lean's compiled files into text: the files of each run in a container of their own, which
 * holds nothing else but the program that reads them. Whatever it leaves is taken for text.
 */
async function readCompiled(box: Sandbox, image: ImageInfo, files: readonly CompiledFile[], to: string, scratch: string, limits: Limits, log: LogTail) {
  const byRun = new Map<string, CompiledFile[]>();
  for (const file of files) byRun.set(file.run ?? "", [...(byRun.get(file.run ?? "") ?? []), file]);
  const groups = [...byRun.values()];
  const runs: { command: string; result: RunResult }[] = [];
  let next = 0;
  const reader = async () => {
    while (next < groups.length) {
      const at = next++;
      const workspace = join(scratch, `read-${at}`);
      await mkdir(join(workspace, JUDGE_DIR), { recursive: true });
      await mkdir(join(workspace, COMPILED_DIR), { recursive: true });
      await writeFile(join(workspace, JUDGE_DIR, "Tell.lean"), LEAN_TELL);
      for (const file of groups[at]) await copyCompiled(file.from, join(workspace, COMPILED_DIR, file.name));
      const modules = [...new Set(groups[at].map((file) => file.name.split(".")[0]))];
      const command = leanTellCommand(modules);
      runs[at] = { command, result: await box.run({ image, workspace, command, limits }, log) };
      for (const told of modules.map((name) => `${name}.txt`)) await copyCompiled(join(workspace, COMPILED_DIR, told), join(to, told));
      await removeTree(workspace);
    }
  };
  await Promise.all(Array.from({ length: Math.min(READERS, groups.length) }, reader));
  return runs;
}

/**
 * Runs the judge on compiled files: prepares its image, puts Lean's files into text, gives a
 * fresh workspace nothing but the judge's own program and that text (for Rocq, whose checker
 * reads them itself, the compiled files), runs it with no network, and reads its answers. Answers are null when the judge couldn't run or didn't finish, and the run says why.
 */
export async function runJudge(
  box: Sandbox,
  request: {
    image: JudgeImage;
    asks: readonly JudgeAsk[];
    compiled: readonly CompiledFile[];
    /** A directory of the judge's own, which is gone when it returns. */
    dir: string;
    limits: Limits;
    /** Reads what Rocq's `Print Assumptions` wrote. */
    assumptions: (lines: string[]) => string[] | null;
  },
  log: LogTail,
  print: (line: string) => void,
): Promise<{ answers: JudgeAnswer[] | null; run: JudgeRun }> {
  const { image, asks, dir, limits } = request;
  const run: JudgeRun = { checker: image.checker, limits };
  const workspace = join(dir, `work-${randomBytes(6).toString("hex")}`);
  try {
    const plan = { from: "judge" as const, image };
    const key = judgeImageKey(image);
    print(`Preparing the judge's image for ${image.checker === "lean4" ? image.toolchain : `Rocq ${image.version}`}.`);
    try {
      run.image = await box.image(plan, { workspace, scratch: join(dir, ".build"), key }, log);
    } catch (error) {
      if (!(error instanceof ImageError)) throw error;
      run.failure = `The judge's image couldn't be prepared: ${error.message}`;
      return { answers: null, run };
    }
    await mkdir(join(workspace, JUDGE_DIR), { recursive: true });
    await mkdir(join(workspace, COMPILED_DIR), { recursive: true });
    if (image.checker === "lean4") await writeFile(join(workspace, JUDGE_DIR, "Judge.lean"), LEAN_JUDGE);
    for (const file of request.compiled) if (!/^[A-Za-z0-9_.]+$/.test(file.name)) throw new HarnessError(`${file.name} isn't a name the judge gives a compiled file`);
    if (image.checker === "lean4") {
      print(`Reading the compiled proofs into text in ${box.engine.name}, with no network, each run's apart from the others'.`);
      run.read = await readCompiled(box, run.image, request.compiled, join(workspace, COMPILED_DIR), dir, limits, log);
      const stopped = run.read.find(({ result }) => result.timedOut || result.outOfMemory)?.result;
      if (stopped) run.failure = `Reading the compiled proofs ${stopped.timedOut ? `passed its time limit of ${limits.minutes} minutes and was stopped` : `ran out of memory, at its limit of ${limits.memory}`}.`;
      if (run.failure) return { answers: null, run };
    } else {
      for (const file of request.compiled) await copyCompiled(file.from, join(workspace, COMPILED_DIR, file.name));
    }
    run.command = image.checker === "lean4" ? leanJudgeCommand(asks) : rocqJudgeCommand(asks);
    let heard = listen(log);
    print(`Running the judge in ${box.engine.name}, with no network, on ${image.checker === "lean4" ? "that text" : "the compiled proofs"} alone.`);
    run.result = await box.run({ image: run.image, workspace, command: run.command, limits }, heard);
    // Writing a copy for the second kernel can take more than the judging did. Where that is what
    // stopped the judge, its answers stand, and any it hadn't reached come from a run without one.
    const copying = image.checker === "lean4" && stoppedCopying(heard.output());
    if (copying && readLeanJudge(heard.output(), asks).some(({ reason }) => reason === UNANSWERED)) {
      print("Running the judge again, without a copy for the second kernel, which stopped it.");
      run.command = leanJudgeCommand(asks, false);
      heard = listen(log);
      run.result = await box.run({ image: run.image, workspace, command: run.command, limits }, heard);
    } else if (copying) {
      const answers = readLeanJudge(heard.output(), asks);
      for (const answer of answers) if (answer.status === "checked") answer.second = "unfinished";
      run.second = { said: "unfinished" };
      return { answers, run };
    }
    if (run.result.timedOut) run.failure = `The judge passed its time limit of ${limits.minutes} minutes and was stopped.`;
    else if (run.result.outOfMemory) run.failure = `The judge ran out of memory, at its limit of ${limits.memory}.`;
    if (run.failure) return { answers: null, run };
    if (image.checker === "rocq") return { answers: readRocqJudge(heard.output(), asks, request.assumptions), run };
    const answers = readLeanJudge(heard.output(), asks);
    if (copying) run.second = { said: "unfinished" };
    else await askSecondKernel(box, run.image, workspace, heard.output(), answers, asks, run, limits, log, print);
    return { answers, run };
  } finally {
    await removeTree(dir);
  }
}

/** The checker a proof file's judge runs, by the file's checker. */
export function judgeChecker(checker: ProofChecker): string {
  return checker === "lean4" ? "Lean's kernel, replaying every declaration" : "rocqchk, Rocq's independent checker";
}
