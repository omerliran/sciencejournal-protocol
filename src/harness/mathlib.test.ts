import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LogTail } from "./files";
import { checkGoalProof } from "./goal-check";
import { whyNotJudged } from "./mathlib";
import type { Sandbox } from "./sandbox";

const image = { checker: "lean4" as const, toolchain: "leanprover/lean4:v4.35.0", mathlib: "a".repeat(40) };

let home: string;
beforeEach(async () => {
  home = await mkdtemp(join(tmpdir(), "sj-mathlib-"));
});
afterEach(() => rm(home, { recursive: true, force: true }));

/** A GitHub that gives these answers in turn, then the last one for good. */
function github(...answers: (Response | Error)[]) {
  const asked: string[] = [];
  const deps = {
    home,
    sleep: async () => {},
    fetch: (async (url: string) => {
      const answer = answers[Math.min(asked.length, answers.length - 1)];
      asked.push(url);
      if (answer instanceof Error) throw answer;
      return answer.clone();
    }) as unknown as typeof fetch,
  };
  return { asked, deps };
}
const says = (status: string) => Response.json({ status });

describe("whether proofs can be judged with an image", () => {
  it("asks about an official commit once on a computer", async () => {
    const { asked, deps } = github(says("behind"));
    expect(await whyNotJudged(image, deps)).toBeNull();
    expect(await whyNotJudged(image, deps)).toBeNull();
    expect(asked).toEqual([`https://api.github.com/repos/leanprover-community/mathlib4/compare/heads/master...${image.mathlib}?per_page=1&page=2`]);
  });

  it("refuses a commit the project never took, each time it is asked", async () => {
    const { asked, deps } = github(says("diverged"));
    expect(await whyNotJudged(image, deps)).toMatch(/isn't a commit the Mathlib project took/);
    expect(await whyNotJudged(image, deps)).toMatch(/isn't a commit/);
    expect(asked).toHaveLength(4);
  });

  it("refuses too old a Lean, and asks nothing about Lean alone or Rocq", async () => {
    const { asked, deps } = github(says("behind"));
    expect(await whyNotJudged({ checker: "lean4", toolchain: "leanprover/lean4:v4.15.0" }, deps)).toMatch(/older than Lean 4\.34\.0/);
    expect(await whyNotJudged({ checker: "lean4", toolchain: "leanprover/lean4:v4.34.0" }, deps)).toBeNull();
    expect(await whyNotJudged({ checker: "rocq", version: "9.0.0" }, deps)).toBeNull();
    expect(asked).toEqual([]);
  });

  it("tries again when GitHub doesn't answer, and decides nothing about the proof when it never does", async () => {
    expect(await whyNotJudged(image, github(new Error("down"), says("behind")).deps)).toBeNull();
    await rm(join(home, ".config"), { recursive: true });
    const down = github(new Error("down"));
    await expect(whyNotJudged(image, down.deps)).rejects.toThrow(/Nothing was decided about the proof/);
    expect(down.asked).toHaveLength(3);
    const limited = github(new Response("", { status: 403 }));
    await expect(whyNotJudged(image, limited.deps)).rejects.toThrow(/answered 403/);
    expect(limited.asked).toHaveLength(1);
  });

  it("is asked before a goal's proof gets an image, which runs the commit's own code as it is built", async () => {
    const box = { capacity: { memoryBytes: 2 ** 33, cpus: 2 }, image: () => { throw new Error("built"); } } as unknown as Sandbox;
    const log = () => new LogTail(1024, 1024);
    const input = { formal: image, imports: ["Mathlib"], contexts: [], statement: "True", proves: "goal" as const, file: "theorem t : True := trivial\n", theorem: "t", minutes: 1 };
    const result = await checkGoalProof(input, box, { dir: join(home, "work"), logs: { build: log(), compile: log(), judge: log() } }, { ...github(says("diverged")).deps, print: () => {} });
    expect(result).toEqual({ verdict: "could_not_run", reason: expect.stringMatching(/isn't a commit the Mathlib project took/) });
  });
});
