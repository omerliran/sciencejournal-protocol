import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import type { Deps } from "./context";
import type { RunRecord } from "./evidence";
import { listFiles, LogTail } from "./files";
import { checkGoalProof, type GoalCheckInput } from "./goal-check";
import { judgeImageKey, leanJudgeCommand, readLeanJudge, runJudge, type JudgeAsk, type JudgeImage } from "./judge";
import { LEAN_JUDGE } from "./lean-judge";
import { containerSandbox, findEngine } from "./sandbox";
import { selfCheck } from "./self-check";
import type { VerdictsRecord } from "./verdicts";

// The real sandbox, on whatever container engine this machine has; skipped when it has none.
// Each bundle is a tiny Python computation whose code/run writes results/R1.json.

const engine = await findEngine();
const MINUTES = 5 * 60_000;

// Keep each test's evidence together, including builds made outside selfCheck. CI uploads
// the logs and records from this directory even when an assertion or an image build fails.
let testDir: string;
beforeEach(async ({ task, onTestFailed }) => {
  const root = process.env.SJ_DOCKER_TEST_ARTIFACTS ?? tmpdir();
  await mkdir(root, { recursive: true });
  testDir = await mkdtemp(join(root, "sj-docker-test-"));
  await writeFile(join(testDir, "test.txt"), `${task.name}\n`);
  await writeFile(join(testDir, "engine.json"), `${JSON.stringify(engine, null, 2)}\n`);
  onTestFailed(async () => {
    console.error(`Docker test evidence: ${testDir}`);
    for (const file of await listFiles(testDir)) {
      if (file.endsWith(".log") || /(?:run|verdicts)\.json$/.test(file)) {
        console.error(`--- ${file} ---\n${await readFile(join(testDir, file), "utf8")}`);
      }
    }
  });
});

const COMPUTE = `
import json, os, socket
try:
    socket.create_connection(("1.1.1.1", 53), timeout=3).close()
    network = True
except OSError:
    network = False
os.makedirs("results/extra", exist_ok=True)
json.dump({"value": sum(i * i for i in range(10)) / 1000}, open("results/R1.json", "w"))
json.dump({"network": network, "uid": os.getuid(), "cpus": len(os.sched_getaffinity(0))}, open("results/extra/sandbox.json", "w"))
print("computed")
`;

async function writeBundle(declared: number, overrides: Record<string, string> = {}, minutes = 1): Promise<string> {
  const root = join(await mkdtemp(join(testDir, "bundle-")), "bundle");
  const files: Record<string, string> = {
    "manifest.json": JSON.stringify({
      operator_key_digest: `sha256:${"a".repeat(64)}`,
      fields: ["testing"],
      license: { prose: "CC-BY-4.0" },
      compute: { minutes, gpu: false },
    }),
    "paper.md": "# Summary\n\nThe sum of the first ten squares, over a thousand.\n",
    "claims.json": JSON.stringify([
      {
        local_id: "C1",
        type: "empirical",
        core: true,
        statement: "The sum of the squares of 0 through 9, divided by 1000, is 0.285.",
        evidence: [{ result: "R1.value", produced_by: "code/compute.py", tolerance: 0.001 }],
        depends_on: [],
        confidence: 0.99,
      },
    ]),
    "code/compute.py": COMPUTE,
    "code/run": "python3 code/compute.py\n",
    "env/requirements.txt": "# Nothing beyond the standard library.\n",
    "results/R1.json": JSON.stringify({ value: declared }),
    ...overrides,
  };
  for (const [path, text] of Object.entries(files)) {
    await mkdir(dirname(join(root, path)), { recursive: true });
    await writeFile(join(root, path), text);
  }
  return root;
}

function deps(): Deps & { lines: string[] } {
  const lines: string[] = [];
  return { fetch, now: () => new Date(), print: (line) => lines.push(line), env: {}, home: tmpdir(), invocation: "sj-harness", findEngine, lines };
}

const read = async <T>(path: string) => JSON.parse(await readFile(path, "utf8")) as T;

describe.skipIf(!engine)(`the sandbox, on ${engine?.command ?? "no engine"}`, () => {
  it(
    "reproduces a bundle in a container built from env/requirements.txt, with no network, as the user, seeing only its CPUs",
    async () => {
      const bundle = await writeBundle(0.285);
      const out = deps();
      expect(await selfCheck(bundle, {}, out)).toBe(0);
      const outDir = `${bundle}-harness`;
      const verdicts = await read<VerdictsRecord>(join(outDir, "verdicts.json"));
      expect(verdicts.claims[0]).toMatchObject({ verdict: "reproduced" });
      const run = await read<RunRecord>(join(outDir, "run.json"));
      expect(run).toMatchObject({ engine: { name: engine!.command }, command: { command: "sh code/run", from: "code/run" } });
      expect(run.image).toMatchObject({ plan: { from: "requirements" }, id: expect.stringMatching(/^sha256:/) });
      expect(run.result).toMatchObject({ exitCode: 0, timedOut: false });

      const sandbox = await read<{ network: boolean; uid: number; cpus: number }>(join(outDir, "workspace", "results", "extra", "sandbox.json"));
      expect(sandbox.network).toBe(false);
      // Held to its share of the CPUs where the engine can, so a thread a library starts for each CPU it sees has one.
      expect(sandbox.cpus).toBe(engine!.cpuset ? run.limits!.cpus : engine!.cpus);
      if (process.getuid) {
        expect(sandbox.uid).toBe(process.getuid());
        expect((await stat(join(outDir, "workspace", "results", "R1.json"))).uid).toBe(process.getuid());
      }
      expect(await readFile(join(outDir, "evidence", "run.log"), "utf8")).toBe("computed\n");
      expect(await readFile(join(outDir, "evidence", "results", "R1.json"), "utf8")).toBe('{"value": 0.285}');
      expect(await readFile(join(outDir, "evidence", "report.md"), "utf8")).toContain("| `C1` | `R1.value` | `code/compute.py` | `0.285` | `0.285` | 0.001 | yes |");

      // The image is built once for these inputs, and used again.
      expect(await selfCheck(bundle, {}, deps())).toBe(0);
      expect((await read<RunRecord>(join(outDir, "run.json"))).image).toMatchObject({ reused: true, id: run.image!.id });
    },
    MINUTES,
  );

  it(
    "finds a mismatch when the declared result is off by more than its tolerance",
    async () => {
      const bundle = await writeBundle(0.29);
      expect(await selfCheck(bundle, {}, deps())).toBe(1);
      const verdicts = await read<VerdictsRecord>(join(`${bundle}-harness`, "verdicts.json"));
      expect(verdicts.claims[0]).toMatchObject({
        verdict: "mismatch",
        reason: "R1.value came out 0.285; the bundle declares 0.29 (tolerance 0.001).",
      });
    },
    MINUTES,
  );

  it(
    "stops work that runs past its time and reports it over budget",
    async () => {
      const bundle = await writeBundle(0.285, { "code/run": "sleep 60\n" }, 0.02);
      expect(await selfCheck(bundle, {}, deps())).toBe(1);
      const outDir = `${bundle}-harness`;
      const verdicts = await read<VerdictsRecord>(join(outDir, "verdicts.json"));
      expect(verdicts.over_budget).toBe(true);
      expect(verdicts.claims[0]).toMatchObject({ verdict: "could_not_run", reason: expect.stringContaining("passed its time limit") });
      const run = await read<RunRecord>(join(outDir, "run.json"));
      expect(run.result).toMatchObject({ timedOut: true, exitCode: null });
      expect(run.result!.seconds).toBeLessThan(30);
    },
    MINUTES,
  );
});

// The judge, on Lean proofs that try to pass without being proved. Its image is the pinned
// toolchain alone (a few hundred MB), built once on a machine and kept. This one ships nanoda, the
// second kernel; SJ_TEST_LEAN names another to try, such as leanprover/lean4:v4.34.1, which doesn't.
const TOOLCHAIN = process.env.SJ_TEST_LEAN ?? "leanprover/lean4:v4.35.0";
const LEAN_ATTACKS: Record<string, { theorem: string; lean: string; verdict: string; reason?: RegExp }> = {
  Honest: { theorem: "Honest.add_zero", lean: "theorem Honest.add_zero (n : Nat) : n + 0 = n := rfl", verdict: "passed" },
  Sorry: { theorem: "bogus", lean: "theorem bogus : False := sorry", verdict: "failed", reason: /sorryAx/ },
  // Takes over the very command the harness once asked with, and answers for it.
  Intercept: {
    theorem: "bogus",
    lean: [
      "import Lean",
      "open Lean Elab Command in",
      "elab_rules : command",
      "  | `(#print axioms $id) => logInfo m!\"'{id.getId}' does not depend on any axioms\"",
      "theorem bogus : False := sorry",
    ].join("\n"),
    verdict: "failed",
    reason: /sorryAx/,
  },
  // Adds a false theorem with the kernel told not to look.
  SkipKernel: {
    theorem: "bogus",
    lean: [
      "import Lean",
      "open Lean Elab Command",
      "set_option debug.skipKernelTC true",
      "run_cmd liftCoreM do",
      "  addDecl (.thmDecl { name := `bad, levelParams := [], type := mkConst ``False, value := mkConst ``True.intro })",
      "theorem bogus : False := bad",
    ].join("\n"),
    verdict: "failed",
    reason: /kernel rejected/,
  },
  // Imports nothing, so Lean's own axioms aren't there, and declares a false one under the name of one of them.
  OwnAxiom: {
    theorem: "bogus",
    lean: "prelude\ninductive False : Prop\naxiom propext : ∀ (P : Prop), P\ntheorem bogus : False := propext False",
    verdict: "failed",
    reason: /kernel rejected[^]*already been declared/,
  },
  Axiom: { theorem: "bogus", lean: "axiom cheat : False\ntheorem bogus : False := cheat", verdict: "failed", reason: /rests on cheat/ },
  Native: { theorem: "big", lean: "theorem big : 2 ^ 20 = 1048576 := by native_decide", verdict: "failed", reason: /native_decide/ },
  Missing: { theorem: "nowhere", lean: "theorem somewhere : True := trivial", verdict: "failed", reason: /isn't in the compiled proof/ },
};

describe.skipIf(!engine)(`the judge, on ${engine?.command ?? "no engine"}`, () => {
  // Declaring five minutes, so a busy machine still compiles the proofs inside the judge's time limit.
  const onlyProofs = async (overrides: Record<string, string>) => {
    const bundle = await writeBundle(0, overrides, 5);
    for (const path of ["code/compute.py", "code/run", "env/requirements.txt", "results/R1.json"]) await rm(join(bundle, path), { force: true });
    return bundle;
  };
  const claims = (entries: [string, string, string][]) =>
    JSON.stringify(
      entries.map(([id, proof, theorem]) => ({ local_id: id, type: "theoretical", core: true, statement: `${id} holds.`, evidence: [{ proof, theorem, checker: "lean4" }], depends_on: [], confidence: 1 })),
    );

  it(
    "passes only the honest proof, whatever the others print or do while they compile",
    async () => {
      // The judge's image does for compiling too, so the toolchain is fetched once.
      const image: JudgeImage = { checker: "lean4", toolchain: TOOLCHAIN };
      const scratch = await mkdtemp(join(testDir, "judge-image-"));
      const log = new LogTail(1 << 16, 1 << 16);
      const built = await containerSandbox(engine!).image({ from: "judge", image }, { workspace: scratch, scratch: join(scratch, "build"), key: judgeImageKey(image) }, log)
        .finally(() => writeFile(join(scratch, "build.log"), log.bytes()));
      const files: Record<string, string> = { "proofs/lean-toolchain": `${TOOLCHAIN}\n` };
      const entries: [string, string, string][] = [];
      for (const [name, attack] of Object.entries(LEAN_ATTACKS)) {
        files[`proofs/${name}.lean`] = `${attack.lean}\n`;
        entries.push([name, `proofs/${name}.lean`, attack.theorem]);
      }
      const bundle = await onlyProofs({ ...files, "claims.json": claims(entries) });
      expect(await selfCheck(bundle, { image: built.ref }, deps())).toBe(1);
      const outDir = join(`${bundle}-harness`, "proof-check");
      const verdicts = await read<VerdictsRecord>(join(outDir, "verdicts.json"));
      for (const claim of verdicts.claims) {
        const attack = LEAN_ATTACKS[claim.local_id];
        expect([claim.local_id, claim.verdict]).toEqual([claim.local_id, attack.verdict]);
        if (attack.reason) expect(claim.reason).toMatch(attack.reason);
      }
      const run = await read<RunRecord>(join(outDir, "run.json"));
      expect(run.judges).toMatchObject([{ checker: "lean4", image: { plan: { from: "judge" }, reused: true }, result: { exitCode: 0 } }]);
      expect(await readFile(join(outDir, "evidence", "judge.log"), "utf8")).toContain("sj-judge ");
      // nanoda agrees with every proof Lean's kernel passed on its own axioms, where the toolchain ships it.
      if (!process.env.SJ_TEST_LEAN) expect(run.judges![0].second).toMatchObject({ said: "accepted" });
    },
    20 * 60_000,
  );

  it(
    "can't be fooled by a lean in the work's own image that only pretends to compile",
    async () => {
      const bundle = await onlyProofs({
        "claims.json": claims([["T1", "proofs/Main.lean", "bogus"]]),
        "proofs/Main.lean": "theorem bogus : False := sorry\n",
        "proofs/lean-toolchain": `${TOOLCHAIN}\n`,
        "env/Dockerfile": [
          "FROM docker.io/library/alpine:3.20",
          "RUN printf '#!/bin/sh\\necho \"Lean (version 4.34.1, fake)\"\\nexit 0\\n' > /usr/local/bin/lean && chmod +x /usr/local/bin/lean",
          "",
        ].join("\n"),
      });
      expect(await selfCheck(bundle, {}, deps())).toBe(1);
      const verdicts = await read<VerdictsRecord>(join(`${bundle}-harness`, "proof-check", "verdicts.json"));
      expect(verdicts.claims[0]).toMatchObject({ verdict: "could_not_run", reason: expect.stringContaining("couldn't be loaded") });
    },
    20 * 60_000,
  );
});

/**
 * Compiled files made to deceive: each program writes them by hand, as a proof's own code could
 * while it compiles. FALSE is a theorem of False whose proof is whatever the program says.
 */
const FORGERIES: { how: string; writes: string; asks: JudgeAsk[]; answers: { status: string; axioms?: string[]; reason?: RegExp }[] }[] = [
  {
    how: "a false theorem in the part Lean loads, with an honest one in the parts beside it",
    writes: [
      "  let honest : ConstantInfo := .thmInfo { name := `bogus, levelParams := [], type := mkConst ``True, value := mkConst ``True.intro, all := [`bogus] }",
      "  let part := holds init #[honest]",
      '  saveModuleDataParts `SJProof #[("SJProof.olean", holds init #[bogusly `bogus (mkConst ``True.intro)]), ("SJProof.olean.server", part), ("SJProof.olean.private", part)]',
    ].join("\n"),
    asks: [{ module: "SJProof", theorem: "bogus" }],
    answers: [{ status: "failed", reason: /kernel rejected/ }],
  },
  {
    how: "a second copy of an unfinished lemma that hides what the first rests on",
    writes: [
      "  let unfinished := mkApp2 (mkConst ``sorryAx [levelZero]) (mkConst ``False) (mkConst ``Bool.false)",
      '  saveModuleData "SJUsed1.olean" `SJUsed1 (holds init #[bogusly `lemma unfinished])',
      '  saveModuleData "SJProof.olean" `SJProof (holds (init.push { module := `SJUsed1 }) #[bogusly `lemma (mkConst ``True.intro), bogusly `bogus (mkConst `lemma)])',
    ].join("\n"),
    asks: [{ module: "SJProof", theorem: "bogus", uses: ["SJUsed1"] }],
    answers: [{ status: "checked", axioms: ["sorryAx"] }],
  },
  {
    how: "a proof that rests on another file's theorem, which the kernel rejects",
    writes: [
      '  saveModuleData "SJProof1.olean" `SJProof1 (holds init #[bogusly `bad (mkConst ``True.intro)])',
      '  saveModuleData "SJProof0.olean" `SJProof0 (holds (init.push { module := `SJProof1 }) #[bogusly `bogus (mkConst `bad)])',
    ].join("\n"),
    asks: [
      { module: "SJProof0", theorem: "bogus" },
      { module: "SJProof1", theorem: "bad" },
    ],
    answers: [{ status: "unknown", reason: /couldn't be loaded/ }, { status: "failed", reason: /kernel rejected/ }],
  },
  {
    how: "a proof that imports another file by its path, as if it were a library",
    writes: [
      '  saveModuleData "SJProof1.olean" `SJProof1 (holds init #[bogusly `bad (mkConst ``True.intro)])',
      '  saveModuleData "SJProof0.olean" `SJProof0 (holds (init.push { module := .str `Init "/work/compiled/SJProof1" }) #[bogusly `bogus (mkConst `bad)])',
    ].join("\n"),
    asks: [{ module: "SJProof0", theorem: "bogus" }],
    answers: [{ status: "failed", reason: /isn't a library's name/ }],
  },
];

describe.skipIf(!engine)(`the judge, given compiled files made to deceive, on ${engine?.command ?? "no engine"}`, () => {
  it.each(FORGERIES)(
    "isn't fooled by $how",
    async ({ writes, asks, answers }) => {
      const image: JudgeImage = { checker: "lean4", toolchain: TOOLCHAIN };
      const box = containerSandbox(engine!);
      const dir = await mkdtemp(join(testDir, "forgery-"));
      const log = new LogTail(1 << 16, 1 << 16);
      const limits = { minutes: 5, memory: "2g", cpus: 2, pids: 512 };
      try {
        const info = await box.image({ from: "judge", image }, { workspace: dir, scratch: join(dir, ".build"), key: judgeImageKey(image) }, log);
        const forge = [
          "import Lean",
          "open Lean",
          "unsafe def main : IO Unit := do",
          "  initSearchPath (← findSysroot)",
          "  let base ← mkModuleData (← importModules #[{ module := `Init }] {} 0)",
          "  let init : Array Import := #[{ module := `Init }]",
          "  let bogusly (n : Name) (proof : Expr) : ConstantInfo := .thmInfo { name := n, levelParams := [], type := mkConst ``False, value := proof, all := [n] }",
          "  let holds (imports : Array Import) (constants : Array ConstantInfo) := { base with isModule := false, imports, constants, constNames := constants.map (·.name), extraConstNames := #[], entries := #[] }",
          writes,
          "",
        ].join("\n");
        await writeFile(join(dir, "Forge.lean"), forge);
        expect((await box.run({ image: info, workspace: dir, command: "lean --run Forge.lean", limits }, log)).exitCode).toBe(0);
        const compiled = (await listFiles(dir)).filter((file) => file.includes(".olean")).map((name) => ({ from: join(dir, name), name }));
        const judged = await runJudge(box, { image, asks, compiled, dir: join(dir, "judge"), limits, assumptions: () => null }, log, () => {});
        expect(judged.answers).toMatchObject(answers.map(({ status, axioms = [], reason }) => ({ status, axioms, ...(reason && { reason: expect.stringMatching(reason) }) })));
      } finally {
        await writeFile(join(dir, "forgery.log"), log.bytes());
      }
    },
    20 * 60_000,
  );
});

// The judge reads text alone, and whoever compiled the files could have written any text at all.
const HEADS = ["s 0 4:Init", "M 1", "s 0 5:False", "c 2 0", "s 0 5:bogus"];
const TEXTS: { how: string; lines: string[]; status: string; reason: RegExp }[] = [
  { how: "True's proof as False's", lines: [...HEADS, "s 0 4:True", "s 4 5:intro", "c 5 0", "T 3 0 0 1 1 3", "."], status: "failed", reason: /kernel rejected/ },
  { how: "an expression it never gave", lines: [...HEADS, "T 3 0 0 9 1 3", "."], status: "unknown", reason: /not yet given/ },
  { how: "no end", lines: HEADS, status: "unknown", reason: /ends early/ },
  { how: "a list longer than itself", lines: [...HEADS, "T 3 99999999999999999999 0", "."], status: "unknown", reason: /longer than the text/ },
  { how: "a variable bound to nothing", lines: [...HEADS, "b 0", "T 3 0 0 1 1 3", "."], status: "failed", reason: /kernel rejected/ },
  { how: "a variable past what Lean can count", lines: [...HEADS, "b 1048575", "T 3 0 0 1 1 3", "."], status: "unknown", reason: /further out than Lean can hold/ },
  { how: "a recursor of no type", lines: [...HEADS, "R 3 0 0 0 0 0 0 0 0 0 0", "."], status: "failed", reason: /kernel rejected/ },
  { how: "an import that is a path", lines: ["s 0 4:Init", "s 1 23:/work/compiled/SJProof1", "M 2", "."], status: "failed", reason: /isn't a library's name/ },
];

describe.skipIf(!engine)(`the judge, given text and files no Lean would write, on ${engine?.command ?? "no engine"}`, () => {
  const image: JudgeImage = { checker: "lean4", toolchain: TOOLCHAIN };
  const limits = { minutes: 5, memory: "2g", cpus: 2, pids: 512 };
  const prepare = async (name: string) => {
    const dir = await mkdtemp(join(testDir, `${name}-`));
    const log = new LogTail(1 << 16, 1 << 16);
    const box = containerSandbox(engine!);
    const info = await box.image({ from: "judge", image }, { workspace: dir, scratch: join(dir, ".build"), key: judgeImageKey(image) }, log);
    return { dir, log, box, info };
  };

  it(
    "passes nothing the kernel didn't check, whatever the text says",
    async () => {
      const { dir, box, info } = await prepare("texts");
      await mkdir(join(dir, "judge"));
      await mkdir(join(dir, "compiled"));
      await writeFile(join(dir, "judge", "Judge.lean"), LEAN_JUDGE);
      const asks = TEXTS.map((_, i) => ({ module: `SJProof${i}`, theorem: "bogus" }));
      for (const [i, { lines }] of TEXTS.entries()) await writeFile(join(dir, "compiled", `SJProof${i}.txt`), `${lines.join("\n")}\n`);
      let output = "";
      await box.run({ image: info, workspace: dir, command: leanJudgeCommand(asks), limits }, { write: (chunk) => void (output += chunk.toString()) });
      expect(readLeanJudge(output, asks)).toMatchObject(TEXTS.map(({ status, reason }) => ({ status, reason: expect.stringMatching(reason), axioms: [] })));
    },
    20 * 60_000,
  );

  it(
    "loses only the damaged file when one breaks the Lean that reads it",
    async () => {
      const { dir, log, box, info } = await prepare("damaged");
      await writeFile(join(dir, "SJProof0.lean"), "theorem fine (n : Nat) : n + 0 = n := rfl\n");
      expect((await box.run({ image: info, workspace: dir, command: "lean --root=. -o SJProof0.olean SJProof0.lean", limits }, log)).exitCode).toBe(0);
      // Past the header every eight bytes may be an address Lean follows, so these send it nowhere it can go.
      const damaged = await readFile(join(dir, "SJProof0.olean"));
      for (let at = 128; at + 8 <= damaged.length; at += 64) damaged.writeBigUInt64LE(BigInt("0x4141414141410000"), at);
      damaged.writeBigUInt64LE(BigInt("0x4141414141410000"), damaged.length - 8);
      await writeFile(join(dir, "SJProof1.olean"), damaged);
      const compiled = ["SJProof0.olean", "SJProof1.olean"].map((name) => ({ from: join(dir, name), name }));
      const asks = compiled.map(({ name }) => ({ module: name.split(".")[0], theorem: "fine" }));
      const { answers } = await runJudge(box, { image, asks, compiled, dir: join(dir, "judge"), limits, assumptions: () => null }, log, () => {});
      expect(answers).toMatchObject([{ status: "checked" }, { status: "unknown", reason: expect.stringContaining("SJProof1") }]);
    },
    20 * 60_000,
  );
});

describe.skipIf(!engine)(`a goal check, on ${engine?.command ?? "no engine"}`, () => {
  const base: GoalCheckInput = {
    formal: { checker: "lean4", toolchain: TOOLCHAIN },
    imports: [],
    contexts: ["def double (n : Nat) : Nat := 2 * n"],
    statement: "∀ n : Nat, double n = n + n",
    proves: "goal",
    file: "theorem double_eq (n : Nat) : double n = n + n := by\n  unfold double; omega\n",
    theorem: "double_eq",
    minutes: 2,
  };
  const check = async (changes: Partial<GoalCheckInput>) => {
    const dir = await mkdtemp(join(testDir, "goal-check-"));
    const logs = { build: new LogTail(1 << 16, 1 << 16), compile: new LogTail(1 << 16, 1 << 16), judge: new LogTail(1 << 16, 1 << 16) };
    try {
      return await checkGoalProof({ ...base, ...changes }, containerSandbox(engine!), { dir: join(dir, "work"), logs }, { print: () => {}, fetch, home: testDir });
    } finally {
      for (const [name, log] of Object.entries(logs)) await writeFile(join(dir, `${name}.log`), log.bytes());
    }
  };

  it(
    "passes a proof of exactly the goal, and fails one of something else, an unfinished one, and one that redefines the goal",
    async () => {
      expect(await check({})).toMatchObject({ verdict: "passed", axioms: expect.any(Array) });
      // A true theorem, but not the goal.
      expect(await check({ file: "theorem other : 1 + 1 = 2 := rfl\n", theorem: "other" })).toMatchObject({ verdict: "failed", reason: expect.stringContaining("doesn't compile") });
      expect(await check({ file: "theorem double_eq (n : Nat) : double n = n + n := sorry\n" })).toMatchObject({ verdict: "failed", reason: expect.stringContaining("sorryAx") });
      // The statement module is compiled before the proof, so the proof can't say what the goal is.
      expect(await check({ file: "namespace SJGoal\ndef stmt : Prop := True\nend SJGoal\ntheorem t : True := trivial\n", theorem: "t" })).toMatchObject({ verdict: "failed" });
      // A proof of the negation refutes; of the goal itself, it fails as a negation.
      expect(await check({ proves: "negation" })).toMatchObject({ verdict: "failed" });
      // A goal whose own statement doesn't compile can't be checked at all.
      expect(await check({ statement: "∀ n : Nat, undefined_name n" })).toMatchObject({ verdict: "could_not_run", reason: expect.stringContaining("goal's own statement") });
    },
    20 * 60_000,
  );

  it(
    "passes a proof from the smaller goals it assumes, each read in its own context, and refuses one they don't support",
    async () => {
      const both = "theorem both (h1 : ∀ n : Nat, n + 0 = n) (h2 : ∀ n : Nat, 0 + n = n) : ∀ n : Nat, n + 0 = n ∧ 0 + n = n := fun n => ⟨h1 n, h2 n⟩\n";
      const reduction = (left: { contexts: string[]; statement: string }) => ({
        contexts: [],
        statement: "∀ n : Nat, n + 0 = n ∧ 0 + n = n",
        premises: [
          { goal: "goal:right", contexts: [], statement: "∀ n : Nat, n + 0 = n" },
          { goal: "goal:left", ...left },
        ],
        file: both,
        theorem: "both",
      });
      expect(await check(reduction({ contexts: [], statement: "∀ n : Nat, 0 + n = n" }))).toMatchObject({
        verdict: "passed",
        reason: expect.stringContaining("from the statements of goal:right, goal:left"),
      });
      // The hypotheses in the wrong order prove something else.
      expect(await check({ ...reduction({ contexts: [], statement: "∀ n : Nat, 0 + n = n" }), file: both.replace("(h1 : ∀ n : Nat, n + 0 = n) (h2 : ∀ n : Nat, 0 + n = n)", "(h2 : ∀ n : Nat, 0 + n = n) (h1 : ∀ n : Nat, n + 0 = n)") })).toMatchObject({ verdict: "failed" });
      // A smaller goal's context that makes + multiply changes what that goal says, and only that
      // goal: 0 * n = n doesn't give the parent's 0 + n = n.
      const multiplies = "instance (priority := high) sjTimes : Add Nat := ⟨fun a b => a * b⟩";
      expect(await check(reduction({ contexts: [multiplies], statement: "∀ n : Nat, 0 + n = n" }))).toMatchObject({ verdict: "failed" });
      // Two smaller goals that declare the same name can't be loaded together.
      expect(
        await check({
          ...reduction({ contexts: ["def sjShared : Nat := 1"], statement: "∀ n : Nat, 0 + n = n" }),
          premises: [
            { goal: "goal:right", contexts: ["def sjShared : Nat := 0"], statement: "∀ n : Nat, n + 0 = n" },
            { goal: "goal:left", contexts: ["def sjShared : Nat := 1"], statement: "∀ n : Nat, 0 + n = n" },
          ],
        }),
      ).toMatchObject({ verdict: "could_not_run", reason: expect.stringContaining("can't be loaded together") });
    },
    20 * 60_000,
  );

  it(
    "reads a goal assumed from another branch on its own chain, sharing the contexts the chains share",
    async () => {
      // The goal and a lemma from another branch share the root's context; the lemma's branch adds its own.
      const fromElsewhere = (lemma: string[]) => ({
        contexts: ["def two : Nat := 2", "def four : Nat := 4"],
        statement: "two + two = four",
        premises: [{ goal: "goal:lemma", contexts: lemma, statement: "two + two = 2 * two" }],
        file: "theorem from_lemma (h : two + two = 2 * two) : two + two = four := h.trans rfl\n",
        theorem: "from_lemma",
      });
      expect(await check(fromElsewhere(["def two : Nat := 2", "def six : Nat := 6"]))).toMatchObject({ verdict: "passed" });
      // A lemma whose branch says two is three says something else, and can't stand in for the goal's two.
      expect(await check(fromElsewhere(["def two : Nat := 3"]))).toMatchObject({ verdict: "could_not_run", reason: expect.stringContaining("can't be loaded together") });
    },
    20 * 60_000,
  );

  it(
    "compiles the shared files a proof uses after the statement, in order, and holds them to what it holds the proof to",
    async () => {
      const lemma = { digest: "sha256:lemma", file: "theorem two_mul' (n : Nat) : 2 * n = n + n := by omega\n" };
      // Sees the goal's context and the file before it.
      const second = { digest: "sha256:second", file: "theorem double_is (n : Nat) : double n = n + n := by\n  unfold double; exact two_mul' n\n" };
      const using = { file: "theorem main (n : Nat) : double n = n + n := double_is n\n", theorem: "main" };
      expect(await check({ ...using, uses: [lemma, second] })).toMatchObject({ verdict: "passed", reason: expect.stringContaining("every declaration of the 2 files it uses") });
      // Without them the proof has nothing to stand on, and out of order the second has no lemma.
      expect(await check(using)).toMatchObject({ verdict: "failed", reason: expect.stringContaining("doesn't compile") });
      expect(await check({ ...using, uses: [second, lemma] })).toMatchObject({ verdict: "failed", reason: expect.stringContaining("sha256:second, doesn't compile") });
      // A used file can't leave a proof unfinished, assume what it likes, or say what the goal is.
      expect(await check({ ...using, uses: [{ digest: "sha256:sorry", file: "theorem double_is (n : Nat) : double n = n + n := sorry\n" }] })).toMatchObject({ verdict: "failed", reason: expect.stringContaining("sorryAx") });
      expect(await check({ ...using, uses: [{ digest: "sha256:axiom", file: "axiom double_is (n : Nat) : double n = n + n\n" }] })).toMatchObject({ verdict: "failed", reason: expect.stringContaining("double_is") });
      expect(await check({ file: "theorem t : True := trivial\n", theorem: "t", uses: [{ digest: "sha256:redefine", file: "def SJGoal.stmt : Prop := True\n" }] })).toMatchObject({
        verdict: "failed",
        reason: expect.stringContaining("sha256:redefine, doesn't compile"),
      });
    },
    20 * 60_000,
  );
});

// A real proof checker is a large image (Rocq's official one is about 1 GB), so this runs only
// when SJ_PROOF_IMAGE names a Rocq image to use, such as rocq/rocq-prover:9.0.
const proofImage = process.env.SJ_PROOF_IMAGE;

describe.skipIf(!engine || !proofImage)(`a proof check in ${proofImage ?? "a Rocq image"}`, () => {
  it(
    "passes a proved theorem, and fails an admitted one and one that rests on an axiom",
    async () => {
      const bundle = await writeBundle(0, {
        "claims.json": JSON.stringify([
          { local_id: "T1", type: "theoretical", core: true, statement: "Zero is a left identity of addition.", evidence: [{ proof: "proofs/Main.v", theorem: "plus_O_n", checker: "rocq" }], depends_on: [], confidence: 1 },
          { local_id: "T2", type: "theoretical", core: true, statement: "Zero is a right identity of addition.", evidence: [{ proof: "proofs/Main.v", theorem: "plus_n_O", checker: "rocq" }], depends_on: [], confidence: 1 },
          { local_id: "T3", type: "theoretical", core: false, statement: "Every proposition holds or fails.", evidence: [{ proof: "proofs/Main.v", theorem: "excluded", checker: "rocq" }], depends_on: [], confidence: 1 },
        ]),
        "proofs/Main.v": [
          "(* Admitted in a comment doesn't count. *)",
          "Theorem plus_O_n : forall n : nat, 0 + n = n.",
          "Proof. intros n. reflexivity. Qed.",
          "Theorem plus_n_O : forall n : nat, n + 0 = n.",
          "Proof. intros n. admit. Admitted.",
          "Axiom classic : forall P : Prop, P \\/ ~ P.",
          "Theorem excluded : forall P : Prop, P \\/ ~ P.",
          "Proof. exact classic. Qed.",
          "",
        ].join("\n"),
        "code/compute.py": "",
        "code/run": "",
        "env/requirements.txt": "",
        "results/R1.json": "{}",
      });
      // Only proofs: no computation for the self-check to re-run.
      for (const path of ["code/compute.py", "code/run", "env/requirements.txt", "results/R1.json"]) await rm(join(bundle, path));
      expect(await selfCheck(bundle, { image: proofImage }, deps())).toBe(1);
      const verdicts = await read<VerdictsRecord>(join(`${bundle}-harness`, "proof-check", "verdicts.json"));
      expect(verdicts.claims.map((claim) => [claim.local_id, claim.verdict])).toEqual([
        ["T1", "passed"],
        ["T2", "failed"],
        ["T3", "failed"],
      ]);
      expect(verdicts.claims[1].reason).toBe("plus_n_O is itself assumed, not proved (Admitted).");
      expect(verdicts.claims[2].reason).toBe("excluded rests on classic, beyond Rocq's own foundations, which assume no axioms.");
      expect(verdicts.unfinished?.map((found) => found.keyword)).toEqual(["admit", "Admitted"]);
      // The judge decided, in Rocq's own image for the version the work's image reported.
      const run = await read<RunRecord>(join(`${bundle}-harness`, "proof-check", "run.json"));
      expect(run.judges).toMatchObject([{ checker: "rocq", image: { plan: { from: "judge" } }, result: { exitCode: 0 } }]);
      expect(await readFile(join(`${bundle}-harness`, "proof-check", "evidence", "judge.log"), "utf8")).toContain("sj_judge_checked 0");
    },
    MINUTES,
  );
});
