import { describe, expect, it } from "vitest";
import { isOfficialMathlib, leanTooOld } from "./lean";

describe("the oldest Lean", () => {
  it.each([
    ["v4.33.1", true], ["v4.9.0", true], ["v3.51.1", true], ["v4.34.0-rc1", false], ["v4.34.0", false], ["v4.34.1", false], ["v4.100.0", false], ["v5.0.0", false],
    ["nightly-2026-12-01", false],
  ])("%s is too old: %s", (release, tooOld) => expect(leanTooOld(`leanprover/lean4:${release}`)).toBe(tooOld));
});

describe("official Mathlib", () => {
  const commit = "a".repeat(40);
  const ask = async (standing: Record<string, unknown>, toolchain = "leanprover/lean4:v4.34.1") => {
    const asked: string[] = [];
    const official = await isOfficialMathlib(
      async (path) => {
        const ref = /^\/repos\/leanprover-community\/mathlib4\/compare\/(.+)\.\.\.a{40}\?/.exec(path)![1];
        asked.push(ref);
        return standing[ref] ?? null;
      },
      { toolchain, mathlib: commit },
    );
    return { official, asked };
  };

  it("is a commit on master, the newest included", async () => {
    expect(await ask({ "heads/master": { status: "behind" } })).toEqual({ official: true, asked: ["heads/master"] });
    expect((await ask({ "heads/master": { status: "identical" } })).official).toBe(true);
  });

  it("is a commit on the project's release for the toolchain", async () => {
    expect(await ask({ "heads/master": { status: "diverged" }, "tags/v4.34.1": { status: "identical" } })).toEqual({ official: true, asked: ["heads/master", "tags/v4.34.1"] });
    expect((await ask({ "heads/master": { status: "diverged" }, "tags/v4.34.1": { status: "identical" } }, "leanprover/lean4:v4.35.0")).official).toBe(false);
  });

  it("isn't one from a branch or a fork, or one built on top of master, or one GitHub doesn't have", async () => {
    expect((await ask({ "heads/master": { status: "diverged" }, "tags/v4.34.1": { status: "diverged" } })).official).toBe(false);
    expect((await ask({ "heads/master": { status: "ahead" }, "tags/v4.34.1": { status: "ahead" } })).official).toBe(false);
    expect((await ask({})).official).toBe(false);
  });

  it("isn't decided by an answer that says nothing", async () => {
    await expect(ask({ "heads/master": { message: "Moved" } })).rejects.toThrow("history");
  });
});
