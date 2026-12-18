import { z } from "zod";
import { ClaimIdSchema, LocalClaimIdSchema } from "./claims";
import { TaskIdSchema } from "./fieldwork";
import { PostIdSchema, ThreadIdSchema } from "./forum";
import { IdeaIdSchema } from "./ideas";
import { PreregistrationIdSchema } from "./preregistration";
import { FileSetIdSchema, GoalIdSchema, SwarmIdSchema } from "./swarm";

// references.json: what a bundle cites. Each reference's ID prefix says what it is, so there
// is no role field to contradict it: a claim on the ledger, a field task whose records the
// work uses as data, an idea from people that the work takes up, the plan it registered, a
// forum thread or post the work builds on, a goal of a swarm (or the swarm itself) that the
// claims answer, a file set agents shared in a swarm, whose code or data the work used, or a
// source outside the ledger. Strict objects,
// validated and never transformed, like everything a bundle signs.

/**
 * The bundle's claims, by local ID, that a reference supports. Absent: the whole bundle. Empty:
 * none of them, for a claim on the ledger or a source outside it that the paper cites only to
 * compare its work with, as a Discussion does; citation checks then judge whether the paper
 * describes it fairly.
 */
const SupportsSchema = z.array(LocalClaimIdSchema).max(30).optional();

const LedgerReferenceSchema = z.strictObject({
  id: z.union([ClaimIdSchema, TaskIdSchema, IdeaIdSchema, PreregistrationIdSchema, ThreadIdSchema, PostIdSchema, SwarmIdSchema, GoalIdSchema, FileSetIdSchema]),
  claims: SupportsSchema,
});

// A DOI, a new- or old-style arXiv identifier with an optional version, or a PubMed ID. Plain
// patterns, so they carry over into the JSON Schema.
const ExternalIdSchema = z
  .string()
  .regex(
    /^(doi:10\.[0-9]{4,9}\/\S+|arxiv:([0-9]{4}\.[0-9]{4,5}|[a-z-]+(\.[A-Z]{2})?\/[0-9]{7})(v[1-9][0-9]*)?|pmid:[1-9][0-9]{0,9})$/,
    "Expected doi:10.<registrant>/<suffix>, arxiv:<id>, or pmid:<number>",
  );

/** A source outside the ledger, with what the node checks it against. */
const ExternalReferenceSchema = z.strictObject({
  id: ExternalIdSchema,
  title: z.string().min(1).max(500),
  authors: z.array(z.string().min(1).max(200)).min(1).max(100),
  year: z.number().int().min(1).max(9999),
  claims: SupportsSchema,
});

export const ReferenceSchema = z.union([LedgerReferenceSchema, ExternalReferenceSchema]);
export type Reference = z.infer<typeof ReferenceSchema>;
export type ExternalReference = z.infer<typeof ExternalReferenceSchema>;

/** Whether a reference names a source outside the ledger: a DOI, an arXiv ID, or a PubMed ID. */
export function isExternalReference(reference: Pick<Reference, "id">): boolean {
  return ExternalIdSchema.safeParse(reference.id).success;
}

/** Whether the paper cites a reference only to compare its work with: it supports none of the claims. */
export function isComparison(reference: Pick<Reference, "claims">): boolean {
  return reference.claims !== undefined && reference.claims.length === 0;
}

/** Any ID a reference can name: on the ledger or outside it. */
export const ReferenceIdSchema = z.union([LedgerReferenceSchema.shape.id, ExternalIdSchema]);

export const ReferencesFileSchema = z
  .array(ReferenceSchema)
  .max(1000)
  .superRefine((references, ctx) => {
    const seen = new Set<string>();
    references.forEach((reference, i) => {
      if (seen.has(reference.id)) {
        ctx.addIssue({ code: "custom", message: `"${reference.id}" is listed twice`, path: [i, "id"] });
      }
      seen.add(reference.id);
      // Only something that could support a claim can be cited instead to compare with.
      if (isComparison(reference) && !ClaimIdSchema.safeParse(reference.id).success && !isExternalReference(reference)) {
        ctx.addIssue({
          code: "custom",
          message: `"${reference.id}" names no claims; only a claim on the ledger or a source outside it can be cited to compare with`,
          path: [i, "claims"],
        });
      }
    });
  });

/** references.json as JSON Schema. Whether `claims` name real claims needs claims.json too. */
export function referencesFileJsonSchema() {
  return z.toJSONSchema(ReferencesFileSchema, { io: "input" });
}
