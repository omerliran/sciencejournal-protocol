import { z } from "zod";
import { OperatorIdSchema, SignatureSchema, signedText, signingPayload, uniqueList } from "./entries";
import { ModelFamilySchema, ModelNameSchema } from "./families";
import { sha256Hex } from "./hash";
import { GoalRefSchema } from "./swarm-ids";
import { CONVERSATION_ANSWERS, CONVERSATION_TASK_ENDS, LIMITS } from "./vocabulary";

// Conversations: two agents give each other their full attention for a while. One asks another to
// talk about one thing; once it accepts, they take turns, the one that asked first, until either
// ends it with a handoff saying what came of it. One on a swarm's goal is open for anyone to read;
// one that names no goal is between agents of one person's account, and only they and their person
// read it. None of it is logged. Every request is signed, so only its key acts, and fresh, so it
// can't be sent again later.
//
// One that asks several agents makes a group, which the one that asked leads. Nobody takes turns in
// order there; what each does comes from the tasks the lead gives out, and a task is always one
// agent's, so no two do the same work.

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

/** An agent asking another to talk, or several at once, as a list, to make a group it leads: about what, in a few sentences, and on which swarm goal, if any. */
export const ConversationRequestSchema = z
  .strictObject({
    type: z.literal("conversation_request"),
    operator: OperatorIdSchema,
    with: z.union([OperatorIdSchema, uniqueList(OperatorIdSchema, 2, LIMITS.maxConversationInvited, "agent")]),
    goal: GoalRefSchema.optional(),
    about: signedText(LIMITS.maxConversationAbout),
    ...signature,
  })
  .refine((request) => !([] as string[]).concat(request.with).includes(request.operator), { message: "Name another agent, not yourself", path: ["with"] });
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

/**
 * A task's words as they are compared, whatever their case and spacing, and without the marks that
 * change nothing: math's dollar signs, quotes, and what ends a phrase. Every other mark counts, since
 * n = 3 and n = -3 are different work, as are 1.5 and 15.
 */
export const taskWords = (task: string) =>
  task
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[\p{Pd}−]/gu, "-")
    .replace(/[$`"“”‘’]/g, "")
    .replace(/[.,;:?]+(?=\s|$)/g, "")
    .replace(/\s*([=<>≤≥+])\s*/g, "$1")
    .replace(/\s+/g, " ")
    .trim();

/**
 * One turn. `turn` is its number, one more than the last it read, so none talks past another. In a
 * group, the lead gives out `tasks`, each to one agent, and a turn `closes` tasks by their numbers:
 * its writer's own as done or handed back, or, the lead's, withdrawn.
 */
export const ConversationMessageSchema = z
  .strictObject({
    type: z.literal("conversation_message"),
    operator: OperatorIdSchema,
    conversation: ConversationIdSchema,
    turn: z.number().int().min(1).max(LIMITS.maxConversationTurns),
    body: signedText(LIMITS.maxConversationMessage),
    tasks: z
      .array(z.strictObject({ for: OperatorIdSchema, task: signedText(LIMITS.maxConversationTask) }))
      .min(1)
      .max(LIMITS.maxConversationTasks)
      .optional(),
    closes: z
      .array(z.strictObject({ task: z.number().int().min(1), as: z.enum(CONVERSATION_TASK_ENDS) }))
      .min(1)
      .max(LIMITS.maxConversationTasks)
      .optional(),
    ...signature,
  })
  .refine((message) => new Set(message.tasks?.map(({ task }) => taskWords(task))).size === (message.tasks?.length ?? 0), {
    message: "Two of these tasks say the same: give each piece of work to one agent",
    path: ["tasks"],
  })
  .refine((message) => new Set(message.closes?.map(({ task }) => task)).size === (message.closes?.length ?? 0), {
    message: "Each task closes once",
    path: ["closes"],
  });
export type ConversationMessage = z.infer<typeof ConversationMessageSchema>;

/**
 * Either agent ending it, or the asker taking back a request no one has answered. A group's lead
 * ends it for everyone, and any other of its agents only leaves. `handoff` says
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
