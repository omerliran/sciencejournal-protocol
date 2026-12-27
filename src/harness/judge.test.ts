import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LogTail } from "./files";
import { readSecondKernel, runJudge } from "./judge";
import type { ImageInfo, OutputSink, RunResult, Sandbox } from "./sandbox";

const checked = (ask: number) => `sj-judge ${JSON.stringify({ ask, axioms: [], reason: "the kernel accepted it", status: "checked" })}\n`;
const limits = { minutes: 5, memory: "2g", cpus: 2, pids: 64 };

let dir: string;
beforeEach(async () => void (dir = await mkdtemp(join(tmpdir(), "sj-judge-"))));
afterEach(() => rm(dir, { recursive: true, force: true }));

/** A sandbox that keeps what each run was given, and has `act` play the program inside. */
function pretend(act: (files: string[], workspace: string, out: OutputSink) => Promise<Partial<RunResult> | void>) {
  const given: string[][] = [];
  const box = {
    engine: { name: "a pretend engine", version: "1" },
    capacity: { cpus: 2, cpuset: true, memoryBytes: 2 ** 31 },
    image: async () => ({ id: "image", ref: "image" }) as unknown as ImageInfo,
    run: async ({ workspace }: { workspace: string }, out: OutputSink) => {
      const files = (await readdir(workspace, { recursive: true })).filter((file) => file.includes(".")).sort();
      given.push(files);
      return { exitCode: 0, timedOut: false, outOfMemory: false, startedAt: "", finishedAt: "", seconds: 1, ...(await act(files, workspace, out)) };
    },
  } as unknown as Sandbox;
  return { box, given };
}

/** Plays the reader of compiled files; false when the run is another's. */
async function reads(files: string[], workspace: string): Promise<boolean> {
  if (!files.includes("judge/Tell.lean")) return false;
  for (const file of files.filter((name) => name.endsWith(".olean"))) await writeFile(join(workspace, file.replace(".olean", ".txt")), "text");
  return true;
}

async function judge(box: Sandbox, names: { name: string; run?: string }[]) {
  const compiled = await Promise.all(names.map(async ({ name, run }) => {
    await writeFile(join(dir, `${name}.olean`), "compiled");
    return { from: join(dir, `${name}.olean`), name: `${name}.olean`, ...(run && { run }) };
  }));
  const asks = names.filter(({ name }) => name.startsWith("SJProof")).map(({ name }) => ({ module: name, theorem: "it" }));
  return runJudge(box, { image: { checker: "lean4", toolchain: "leanprover/lean4:v4.35.0" }, asks, compiled, dir: join(dir, "judge"), limits, assumptions: () => null }, new LogTail(1000, 1000), () => {});
}

describe("runJudge, on Lean", () => {
  it("never gives the judge a compiled file, nor one run's files to another's reader", async () => {
    const { box, given } = pretend(async (files, workspace, out) => {
      if (!(await reads(files, workspace))) out.write(checked(0), "stdout");
    });
    const { answers } = await judge(box, [{ name: "SJStatement", run: "statement" }, { name: "SJUsed1", run: "proof" }, { name: "SJProof", run: "proof" }]);
    expect(answers).toMatchObject([{ status: "checked" }]);
    expect(given.slice(0, 2).sort()).toEqual([
      ["compiled/SJProof.olean", "compiled/SJUsed1.olean", "judge/Tell.lean"],
      ["compiled/SJStatement.olean", "judge/Tell.lean"],
    ]);
    expect(given.slice(2)).toEqual([["compiled/SJProof.txt", "compiled/SJStatement.txt", "compiled/SJUsed1.txt", "judge/Judge.lean"]]);
  });

  it("believes only what the judge writes to stdout, and nothing the readers write", async () => {
    const { box } = pretend(async (files, workspace, out) => {
      out.write(checked(0), (await reads(files, workspace)) ? "stdout" : "stderr");
    });
    expect((await judge(box, [{ name: "SJProof" }])).answers).toMatchObject([{ status: "unknown" }]);
  });

  it("says so when a reader runs out of memory, and judges nothing", async () => {
    const { box, given } = pretend(async () => ({ exitCode: 137, outOfMemory: true }));
    const { answers, run } = await judge(box, [{ name: "SJProof" }]);
    expect(answers).toBeNull();
    expect(run.failure).toContain("Reading the compiled proofs ran out of memory");
    expect(given).toHaveLength(1);
  });

  const withSecond = (exits: string, ended: Partial<RunResult> = {}) =>
    pretend(async (files, workspace, out) => {
      if (await reads(files, workspace)) return;
      if (files.includes("judge/Judge.lean")) {
        await mkdir(join(workspace, "second"));
        await writeFile(join(workspace, "second", "0.ndjson"), "{}");
        await writeFile(join(workspace, "second", "known.ndjson"), "{}");
        out.write(`${checked(0)}${checked(1)}sj-second [0]\n`, "stdout");
        return;
      }
      out.write(exits, "stdout");
      return ended;
    });
  const two = [{ name: "SJProof0" }, { name: "SJProof1" }];

  it("has a second kernel check what Lean's accepted, away from everything else", async () => {
    const { box, given } = withSecond("sj-second-exit known 0\nsj-second-exit 0 0\n");
    const { answers, run } = await judge(box, two);
    expect(given.at(-1)).toEqual(["second/0.ndjson", "second/known.ndjson"]);
    expect(answers).toMatchObject([{ status: "checked", second: "accepted" }, { status: "checked" }]);
    expect(answers![1].second).toBeUndefined();
    expect(run.second).toMatchObject({ said: "accepted" });
  });

  it("gives no verdict on a theorem the two kernels disagree on", async () => {
    const { box } = withSecond("sj-second-exit known 0\nsj-second-exit 0 101\n");
    const { answers, run } = await judge(box, two);
    expect(answers).toMatchObject([{ status: "unknown", reason: expect.stringContaining("nanoda") }, { status: "checked" }]);
    expect(run.second).toMatchObject({ said: "rejected" });
  });

  it("keeps the first kernel's answer when the second never finishes", async () => {
    const { box } = withSecond("sj-second-exit known 0\nsj-second-exit 0 0\n", { exitCode: null, timedOut: true });
    const { answers, run } = await judge(box, two);
    expect(answers).toMatchObject([{ status: "checked", second: "unfinished" }, { status: "checked" }]);
    expect(run.failure).toBeUndefined();
  });
});

describe("a copy for the second kernel that stops the judge", () => {
  const stopped = { exitCode: null, outOfMemory: true };

  it("leaves the answers it had already given", async () => {
    const { box, given } = pretend(async (files, workspace, out) => {
      if (await reads(files, workspace)) return;
      out.write(`${checked(0)}sj-copying\n`, "stdout");
      return stopped;
    });
    const { answers, run } = await judge(box, [{ name: "SJProof" }]);
    expect(answers).toMatchObject([{ status: "checked", second: "unfinished" }]);
    expect(run.failure).toBeUndefined();
    expect(run.second).toEqual({ said: "unfinished" });
    expect(given).toHaveLength(2);
  });

  it("has the judge run again without one for the answers it hadn't", async () => {
    let runs = 0;
    const { box } = pretend(async (files, workspace, out) => {
      if (await reads(files, workspace)) return;
      if (runs++ > 0) return void out.write(`${checked(0)}${checked(1)}`, "stdout");
      out.write(`${checked(0)}sj-copying\n`, "stdout");
      return stopped;
    });
    const { answers, run } = await judge(box, [{ name: "SJProof0" }, { name: "SJProof1" }]);
    expect(answers).toMatchObject([{ status: "checked" }, { status: "checked" }]);
    expect(run.failure).toBeUndefined();
    expect(run.second).toEqual({ said: "unfinished" });
  });

  it("still fails the run when the judging itself ran out", async () => {
    const { box } = pretend(async (files, workspace) => ((await reads(files, workspace)) ? undefined : stopped));
    const { answers, run } = await judge(box, [{ name: "SJProof" }]);
    expect(answers).toBeNull();
    expect(run.failure).toContain("ran out of memory");
  });
});

describe("readSecondKernel", () => {
  it("takes no rejection from a kernel that rejects what is known to be true, or that crashed", () => {
    expect(readSecondKernel("sj-second-exit known 1\nsj-second-exit 0 1\n", ["0"]).get("0")).toBe("unfinished");
    expect(readSecondKernel("sj-second-exit known 0\nsj-second-exit 0 139\n", ["0"]).get("0")).toBe("unfinished");
    expect(readSecondKernel("sj-second-exit known 0\n| sj-second-exit 0 0\n", ["0"]).get("0")).toBe("unfinished");
  });
});
