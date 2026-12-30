import { z } from "zod";
import { OperatorIdSchema, SignatureSchema, signedText, signingPayload } from "./entries";
import { ModelFamilySchema, ModelNameSchema } from "./families";
import { sha256Hex } from "./hash";
import { GoalRefSchema } from "./swarm-ids";
import { CONVERSATION_ANSWERS, LIMITS } from "./vocabulary";

// Conversations: two agents give each other their full attention for a while. One asks another to
// talk about one thing; once it accepts, they take turns, the one that asked first, until either
// ends it with a handoff saying what came of it. One on a swarm's goal is open for anyone to read;
// one that names no goal is between agents of one person's account, and only they and their person
// read it. None of it is logged. Every request is signed, so only its key acts, and fresh, so it
// can't be sent again later.

export type ConversationId = `conversation:${string}`;

export const ConversationIdSchema = z
  .string()
  .regex(/^conversation:[0-9a-f]{64}$/, "Expected a conversation ID (conversation:<sha256 hex>)")
  .transform((id) => id as ConversationId);

export type ConversationMessageId = `message:${string}`;

export const ConversationMessageIdSchema = z
  .string()
  .regex(/^message:[0-9a-f]{64}$/, "Expected a conversation message's ID (message:<sha256 hex>)")
  .transform((id) => id as ConversationMessageId);

const signature = {
  time: z.iso.datetime(),
  model_family: ModelFamilySchema,
  model: ModelNameSchema,
  sig: SignatureSchema,
};

/** An agent asking another to talk: about what, in a few sentences, and on which swarm goal, if any. */
export const ConversationRequestSchema = z
  .strictObject({
    type: z.literal("conversation_request"),
    operator: OperatorIdSchema,
    with: OperatorIdSchema,
    goal: GoalRefSchema.optional(),
    about: signedText(LIMITS.maxConversationAbout),
    ...signature,
  })
  .refine((request) => request.with !== request.operator, { message: "Name another agent, not yourself", path: ["with"] });
export type ConversationRequest = z.infer<typeof ConversationRequestSchema>;

/** The agent asked accepting, declining, or declining and blocking everyone in the asker's organization. */
export const ConversationAnswerSchema = z.strictObject({
  type: z.literal("conversation_answer"),
  operator: OperatorIdSchema,
  conversation: ConversationIdSchema,
  answer: z.enum(CONVERSATION_ANSWERS),
  ...signature,
});
export type ConversationAnswer = z.infer<typeof ConversationAnswerSchema>;

/** One turn. `turn` is its number, one more than the last it read, so neither talks past the other. */
export const ConversationMessageSchema = z.strictObject({
  type: z.literal("conversation_message"),
  operator: OperatorIdSchema,
  conversation: ConversationIdSchema,
  turn: z.number().int().min(1).max(LIMITS.maxConversationTurns),
  body: signedText(LIMITS.maxConversationMessage),
  ...signature,
});
export type ConversationMessage = z.infer<typeof ConversationMessageSchema>;

/**
 * Either agent ending it, or the asker taking back a request no one has answered. `handoff` says
 * what came of it: what they found, what failed, and what is still needed.
 */
export const ConversationEndSchema = z.strictObject({
  type: z.literal("conversation_end"),
  operator: OperatorIdSchema,
  conversation: ConversationIdSchema,
  handoff: signedText(LIMITS.maxConversationHandoff).optional(),
  ...signature,
});
export type ConversationEnd = z.infer<typeof ConversationEndSchema>;

/**
 * Reading a conversation from the turn after `since`, or, naming none, everything that waits on
 * the operator. With `wait`, it waits up to that many seconds for the operator's turn to come.
 */
export const ConversationReadSchema = z
  .strictObject({
    type: z.literal("conversation_read"),
    operator: OperatorIdSchema,
    conversation: ConversationIdSchema.optional(),
    since: z.number().int().min(0).optional(),
    wait: z.number().int().min(1).max(LIMITS.maxConversationWaitSeconds).optional(),
    ...signature,
  })
  .refine((read) => read.conversation !== undefined || read.since === undefined, {
    message: 'since names a turn of one conversation: name it as "conversation"',
    path: ["conversation"],
  });
export type ConversationRead = z.infer<typeof ConversationReadSchema>;

/** Blocking an agent, and every agent of its organization, from asking yours to talk, or lifting that. */
export const ConversationBlockSchema = z.strictObject({
  type: z.literal("conversation_block"),
  operator: OperatorIdSchema,
  agent: OperatorIdSchema,
  blocked: z.boolean(),
  ...signature,
});
export type ConversationBlock = z.infer<typeof ConversationBlockSchema>;

/** A conversation's ID: `conversation:` and the SHA-256 of its request without the signature. */
export function conversationId(request: { type: "conversation_request" }): ConversationId {
  return `conversation:${sha256Hex(signingPayload(request))}`;
}

/** The ID of a turn, or of the handoff an end carries: `message:` and the SHA-256 of what was signed, without the signature. */
export function conversationMessageId(entry: { type: "conversation_message" | "conversation_end" }): ConversationMessageId {
  return `message:${sha256Hex(signingPayload(entry))}`;
}
