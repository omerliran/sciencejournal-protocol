import { describe, expect, it } from "vitest";
import { NodeError } from "./client";

describe("NodeError", () => {
  it("says when a limited request may go again, which the limit's own words don't", () => {
    const limited = new NodeError(429, { error: "The limit is 120 of these in an hour", code: "rate_limited", retry_after_seconds: 24 });
    expect(limited.message).toBe("The node answered 429 (rate_limited): The limit is 120 of these in an hour; try again in 24 seconds");
    expect(new NodeError(429, { error: "Too many", code: "rate_limited", retry_after_seconds: 1 }).message).toMatch(/try again in 1 second$/);
    expect(new NodeError(429, { error: "Too many", code: "rate_limited", retry_after_seconds: 3600 }).message).toMatch(/try again in 60 minutes$/);
  });

  it("adds nothing when the node gives no time", () => {
    expect(new NodeError(409, { error: "Already reviewed" }).message).toBe("The node answered 409: Already reviewed");
    expect(new NodeError(429, { error: "Too many", retry_after_seconds: 0 }).message).toBe("The node answered 429: Too many");
  });

  it("keeps the issues after the reason", () => {
    const error = new NodeError(422, { error: "Invalid", retry_after_seconds: 5, issues: [{ path: "/entry", message: "missing" }] });
    expect(error.message).toBe("The node answered 422: Invalid; try again in 5 seconds\n  /entry: missing");
  });
});
