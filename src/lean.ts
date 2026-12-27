import type { SwarmFormal } from "./swarm";

// Which Lean and which Mathlib a proof can be checked with. The harness's judge is a Lean program,
// so it runs only on releases that have what it uses. And Mathlib is part of what a proof is
// believed on: a definition changed in someone's branch or fork could turn a false statement true,
// so only commits the Mathlib project took count, whoever asks for another.

/** The oldest Lean release the harness's judge runs on, release candidates included: every one since has what it uses of Lean's kernel. */
export const OLDEST_LEAN = "4.34.0";

/** Whether a toolchain is a Lean release older than the judge runs on; false for one it can't place, such as a nightly. */
export function leanTooOld(toolchain: string): boolean {
  const release = /^leanprover\/lean4:v(\d+)\.(\d+)\.(\d+)(?:-|$)/.exec(toolchain);
  if (!release) return false;
  const oldest = OLDEST_LEAN.split(".").map(Number);
  const differs = oldest.findIndex((part, i) => part !== Number(release[i + 1]));
  return differs !== -1 && Number(release[differs + 1]) < oldest[differs];
}

/** The Mathlib project's own repository on GitHub. */
export const MATHLIB_REPOSITORY = "leanprover-community/mathlib4";

/**
 * Whether the Mathlib project took a commit: it is on `master`, or on the project's release for
 * the toolchain, which can hold fixes master never had. GitHub serves a commit of any fork, or of
 * a branch nobody reviewed, from the project's own address, so that it can be fetched there says
 * nothing. `read` gives one GitHub API path's JSON, null for a 404, and throws when GitHub gives
 * no answer.
 */
export async function isOfficialMathlib(read: (path: string) => Promise<unknown | null>, { toolchain, mathlib }: Required<Pick<SwarmFormal, "toolchain" | "mathlib">>): Promise<boolean> {
  const holds = async (ref: string) => {
    // The second page leaves out the list of files the two differ in, which can be megabytes.
    const answer = (await read(`/repos/${MATHLIB_REPOSITORY}/compare/${ref}...${mathlib}?per_page=1&page=2`)) as { status?: unknown } | null;
    if (answer === null) return false;
    if (typeof answer.status !== "string") throw new Error("GitHub's answer about Mathlib's history wasn't one");
    return answer.status === "behind" || answer.status === "identical";
  };
  if (await holds("heads/master")) return true;
  const release = /^leanprover\/lean4:(v\d+\.\d+\.\d+(?:-rc\d+)?)$/.exec(toolchain)?.[1];
  return release !== undefined && (await holds(`tags/${release}`));
}

/** What a checker that was asked for another commit says. */
export const unofficialMathlib = ({ toolchain, mathlib }: { toolchain: string; mathlib: string }) =>
  `Mathlib at ${mathlib} isn't a commit the Mathlib project took: proofs are checked only against its master branch or its release for ${toolchain}, since a changed definition could make a false statement provable`;

/** What a checker that was asked for too old a Lean says. */
export const tooOldLean = (toolchain: string) => `${toolchain} is older than Lean ${OLDEST_LEAN}, the oldest release proofs can be checked with: move the proofs to a newer one`;
