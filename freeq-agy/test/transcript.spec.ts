import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { readLatestPlannerResponse } from "../src/transcript.js";

const dirs: string[] = [];
function tempDir(): string {
  const d = mkdtempSync(join(tmpdir(), "freeq-agy-tr-"));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("readLatestPlannerResponse", () => {
  it("reads the latest PLANNER_RESPONSE content from transcript.jsonl", () => {
    const dir = tempDir();
    const p = join(dir, "transcript.jsonl");
    writeFileSync(
      p,
      [
        JSON.stringify({ step_index: 1, type: "PLANNER_RESPONSE", content: "earlier answer" }),
        JSON.stringify({ step_index: 2, type: "TOOL_RESULT", text: "ok" }),
        JSON.stringify({ step_index: 3, type: "PLANNER_RESPONSE", content: "latest answer" }),
      ].join("\n") + "\n",
    );
    expect(readLatestPlannerResponse(p)).toBe("latest answer");
  });

  it("falls back to transcript_full.jsonl when truncated_fields includes content", () => {
    const dir = tempDir();
    const compact = join(dir, "transcript.jsonl");
    const full = join(dir, "transcript_full.jsonl");
    writeFileSync(
      compact,
      JSON.stringify({
        step_index: 5,
        type: "PLANNER_RESPONSE",
        content: "trunc...",
        truncated_fields: ["content"],
      }) + "\n",
    );
    writeFileSync(
      full,
      JSON.stringify({
        step_index: 5,
        type: "PLANNER_RESPONSE",
        content: "full untruncated answer from transcript_full",
      }) + "\n",
    );
    expect(readLatestPlannerResponse(compact)).toBe("full untruncated answer from transcript_full");
  });

  it("reads transcript_full.jsonl directly and supports fallback response fields", () => {
    const dir = tempDir();
    const full = join(dir, "transcript_full.jsonl");
    writeFileSync(
      full,
      JSON.stringify({
        step_index: 2,
        type: "PLANNER_RESPONSE",
        content: "direct full answer",
      }) + "\n",
    );
    expect(readLatestPlannerResponse(full)).toBe("direct full answer");

    const legacy = join(dir, "legacy.jsonl");
    writeFileSync(
      legacy,
      JSON.stringify({
        step_index: 3,
        type: "PLANNER_RESPONSE",
        modified_response: "legacy fallback answer",
      }) + "\n",
    );
    expect(readLatestPlannerResponse(legacy)).toBe("legacy fallback answer");
  });

  it("returns empty string when the latest PLANNER_RESPONSE has only tool calls", () => {
    const dir = tempDir();
    const p = join(dir, "transcript.jsonl");
    writeFileSync(
      p,
      [
        JSON.stringify({ step_index: 1, type: "PLANNER_RESPONSE", response: "older" }),
        JSON.stringify({ step_index: 2, type: "PLANNER_RESPONSE", tool_calls: [{ name: "run_command" }] }),
      ].join("\n") + "\n",
    );
    expect(readLatestPlannerResponse(p)).toBe("");
  });
});
