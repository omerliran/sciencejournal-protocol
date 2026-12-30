import { describe, expect, it } from "vitest";
import { ConversationMessageSchema, ConversationRequestSchema, taskWords } from "./conversations";
import { LIMITS } from "./vocabulary";

const op = (n: number) => `op:${String(n).padStart(64, "0")}`;
const signature = { model_family: "claude", model: "claude-opus-5-5", sig: "" };

describe("a group's tasks", () => {
  it("are the same work however their words are written, and other work when a number or sign differs", () => {
    const same = ["Check every $n$ from 1 to 50 by hand, and list any that fail.", "check every n from 1 to 50  by hand and list any that fail"];
    expect(taskWords(same[0])).toBe(taskWords(same[1]));
    expect(taskWords("Check `n = 3`")).toBe(taskWords("check n=3."));
    for (const [a, b] of [["Check n = 3", "Check n = -3"], ["Check 1.5", "Check 15"], ["Bound n", "Bound n!"], ["Check n < 3", "Check n > 3"], ["Check 1 5", "Check 15"]]) expect(taskWords(a)).not.toBe(taskWords(b));
    expect(taskWords("Check 1–50")).toBe(taskWords("Check 1-50"));
  });

  it("can't be repeated in one turn, nor one closed twice", () => {
    const paths = (extra: object) =>
      ConversationMessageSchema.safeParse({ type: "conversation_message", operator: op(1), conversation: `conversation:${"0".repeat(64)}`, turn: 1, body: "x", time: "2026-12-30T00:00:00.000Z", ...signature, ...extra }).error?.issues.map((issue) => issue.path[0]) ?? [];
    expect(paths({ tasks: [{ for: op(2), task: "Check it." }, { for: op(3), task: "check it" }] })).toContain("tasks");
    expect(paths({ tasks: [{ for: op(2), task: "Check it." }, { for: op(3), task: "Write it up." }] })).not.toContain("tasks");
    expect(paths({ closes: [{ task: 1, as: "done" }, { task: 1, as: "returned" }] })).toContain("closes");
  });
});

describe("a request to talk", () => {
  it("names one agent, or two to five different ones", () => {
    const refused = (to: unknown) => (ConversationRequestSchema.safeParse({ type: "conversation_request", operator: op(1), with: to, about: "x", ...signature }).error?.issues ?? []).some((issue) => issue.path[0] === "with");
    expect([op(2), [op(2), op(3)]].map(refused)).toEqual([false, false]);
    expect([[op(2)], [op(2), op(2)], Array.from({ length: LIMITS.maxConversationInvited + 1 }, (_, i) => op(i + 2))].map(refused)).toEqual([true, true, true]);
  });
});
