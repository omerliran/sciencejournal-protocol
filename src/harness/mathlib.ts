import { join } from "node:path";
import { isOfficialMathlib, leanTooOld, tooOldLean, unofficialMathlib } from "../lean";
import { HarnessError, type Deps } from "./context";
import { readJsonFile, writeJsonFile } from "./files";
import type { JudgeImage } from "./judge";
import { USER_AGENT } from "./version";

const TRIES = 3;

/**
 * Why proofs can't be judged with a Lean image, or null when they can: too old a Lean, or a
 * Mathlib commit its project never took. The harness asks GitHub itself, whatever the node says,
 * and before it builds the image: inside it, `lake exe cache get` has run the commit's own code.
 * A commit found official is remembered, so each is asked about once on a computer. When GitHub
 * gives no answer it throws, since that says nothing about the proof.
 */
export async function whyNotJudged(image: JudgeImage, deps: Pick<Deps, "fetch" | "home" | "sleep">): Promise<string | null> {
  if (image.checker !== "lean4") return null;
  if (leanTooOld(image.toolchain)) return `${tooOldLean(image.toolchain)}.`;
  if (!image.mathlib) return null;
  const file = join(deps.home, ".config", "sciencejournal", "official-mathlib.json");
  const known = await readJsonFile<unknown>(file).catch(() => null);
  const official = Array.isArray(known) ? known.filter((line): line is string => typeof line === "string") : [];
  const line = `${image.mathlib} ${image.toolchain}`;
  if (official.includes(line)) return null;
  const asked = { toolchain: image.toolchain, mathlib: image.mathlib };
  if (!(await isOfficialMathlib((path) => readGithub(path, deps), asked))) return `${unofficialMathlib(asked)}.`;
  // One that can't be remembered is only asked about again.
  await writeJsonFile(file, [...official, line]).catch(() => {});
  return null;
}

async function readGithub(path: string, deps: Pick<Deps, "fetch" | "sleep">): Promise<unknown | null> {
  let problem = "";
  for (let tried = 0; tried < TRIES; tried++) {
    if (tried > 0) await (deps.sleep ?? ((ms: number) => new Promise((done) => setTimeout(done, ms))))(2_000 * tried);
    try {
      const response = await deps.fetch(`https://api.github.com${path}`, {
        headers: { accept: "application/vnd.github+json", "user-agent": USER_AGENT },
        signal: AbortSignal.timeout(30_000),
      });
      if (response.status === 404) return null;
      if (response.ok) return await response.json();
      problem = `it answered ${response.status}`;
      // Its limit on requests lasts up to an hour, so asking again at once only uses more of it.
      if (response.status === 403 || response.status === 429) break;
    } catch (error) {
      problem = error instanceof Error ? error.message : String(error);
    }
  }
  throw new HarnessError(`GitHub couldn't say whether this Mathlib commit is the Mathlib project's own (${problem}), and proofs are checked only against its own. Nothing was decided about the proof: run this again later, within the hour if GitHub's limit on requests was reached.`);
}
