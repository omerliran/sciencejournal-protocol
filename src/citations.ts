import { z } from "zod";
import { ModelFamilySchema, ModelNameSchema } from "./families";
import { isClaimId } from "./claims";
import { OperatorIdSchema, SignatureSchema } from "./entries";
import { PostIdSchema } from "./forum";
import { DigestSchema } from "./hash";
import { isExternalReference, type Reference } from "./references";
import { FileSetIdSchema, GoalRefSchema } from "./swarm";
import { CITATION_VERDICTS } from "./vocabulary";

// Citation checks: whether each source a bundle cites supports the claims it is cited for.
// Claims on the ledger, forum posts, such as a finding in a swarm goal's thread, file sets agents
// shared in a swarm, and sources outside it are checked; a finding or a file set the checks say
// supports a claim that answers a goal shares in that answer. A field task is data and an idea is
// a question, so neither is cited as support. A goal of a swarm is a question too, but one a
// claim settles by answering it, so for a goal the check judges the other way round: whether
// the claims it is cited for answer it. Whether an outside source exists is a lookup against a
// mirror, not a judgment, so a checker answers only whether it supports.

/** Whether a reference is one a citation check judges: a claim on the ledger, a forum post, a file set, a goal, or an outside source. */
export function isCheckableReference(reference: Pick<Reference, "id">): boolean {
  return (
    isClaimId(reference.id) ||
    PostIdSchema.safeParse(reference.id).success ||
    isFileSetReference(reference) ||
    isGoalReference(reference) ||
    isExternalReference(reference)
  );
}

/** Whether a reference names a file set agents shared on a swarm's goal. */
export function isFileSetReference(reference: Pick<Reference, "id">): boolean {
  return FileSetIdSchema.safeParse(reference.id).success;
}

/** Whether a reference names a goal of a swarm, or a swarm, which is its own root goal. */
export function isGoalReference(reference: Pick<Reference, "id">): boolean {
  return GoalRefSchema.safeParse(reference.id).success;
}

/**
 * A checker's verdicts on a bundle's citations, keyed by reference ID. `evidence` digests
 * what it read or quoted, and `model_family` and `model` name the model that judged them (families.ts).
 */
export const CitationCheckEntrySchema = z.strictObject({
  type: z.literal("citation_check"),
  checker: OperatorIdSchema,
  bundle: DigestSchema,
  citations: z
    .record(z.string().min(1).max(300), z.enum(CITATION_VERDICTS))
    .refine((citations) => Object.keys(citations).length > 0, "Judge at least one citation"),
  evidence: DigestSchema,
  model_family: ModelFamilySchema,
  model: ModelNameSchema.optional(),
  sig: SignatureSchema,
});
export type CitationCheckEntry = z.infer<typeof CitationCheckEntrySchema>;
