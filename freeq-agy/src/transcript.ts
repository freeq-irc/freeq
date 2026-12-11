/**
 * Read the latest assistant text (`PLANNER_RESPONSE`) from an Antigravity
 * transcript JSONL file.
 *
 * `transcript.jsonl` is compact and may mark long fields in `truncated_fields`;
 * when that happens, we read the matching entry from `transcript_full.jsonl`
 * in the same directory. `agy` CLI passes `transcript_full.jsonl` directly as
 * `transcriptPath`, in which case no fallback read is needed.
 */
import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

interface TranscriptEntry {
  type?: unknown;
  step_index?: unknown;
  stepIndex?: unknown;
  content?: unknown;
  response?: unknown;
  modified_response?: unknown;
  modifiedResponse?: unknown;
  text?: unknown;
  truncated_fields?: unknown;
  truncatedFields?: unknown;
  plannerResponse?: Record<string, unknown>;
}

const str = (v: unknown): string | undefined => (typeof v === "string" && v.length > 0 ? v : undefined);

function isPlannerResponse(entry: TranscriptEntry): boolean {
  const t = typeof entry.type === "string" ? entry.type : "";
  return t === "PLANNER_RESPONSE" || t === "CORTEX_STEP_TYPE_PLANNER_RESPONSE" || !!entry.plannerResponse;
}

function extractText(entry: TranscriptEntry): string {
  const direct =
    str(entry.content) ??
    str(entry.modified_response) ??
    str(entry.modifiedResponse) ??
    str(entry.response) ??
    str(entry.text);
  if (direct !== undefined) return direct;
  const pr = entry.plannerResponse;
  if (pr && typeof pr === "object") {
    return (
      str(pr.content) ??
      str(pr.modifiedResponse) ??
      str(pr.modified_response) ??
      str(pr.response) ??
      str(pr.text) ??
      ""
    );
  }
  return "";
}

function hasTruncatedFields(entry: TranscriptEntry): boolean {
  const tf = entry.truncated_fields ?? entry.truncatedFields;
  if (Array.isArray(tf)) return tf.length > 0;
  if (tf && typeof tf === "object") return Object.keys(tf).length > 0;
  return Boolean(tf);
}

function stepIndexOf(entry: TranscriptEntry): number | undefined {
  const idx = entry.step_index ?? entry.stepIndex;
  return typeof idx === "number" ? idx : undefined;
}

function parseJsonLines(path: string): TranscriptEntry[] {
  if (!existsSync(path)) return [];
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    return [];
  }
  const out: TranscriptEntry[] = [];
  for (const line of raw.split("\n")) {
    if (!line.trim()) continue;
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed === "object") out.push(parsed as TranscriptEntry);
    } catch {
      /* ignore torn trailing line */
    }
  }
  return out;
}

/**
 * Return the text of the latest `PLANNER_RESPONSE` entry in `transcriptPath`,
 * or `""` if none exists or the latest planner response had no text (e.g.
 * tool-call-only step).
 */
export function readLatestPlannerResponse(transcriptPath: string | undefined): string {
  if (!transcriptPath) return "";
  const entries = parseJsonLines(transcriptPath);
  let latestIdx = -1;
  for (let i = entries.length - 1; i >= 0; i--) {
    if (isPlannerResponse(entries[i]!)) {
      latestIdx = i;
      break;
    }
  }
  if (latestIdx < 0) return "";

  let entry = entries[latestIdx]!;
  if (hasTruncatedFields(entry) && basename(transcriptPath) !== "transcript_full.jsonl") {
    const fullPath = join(dirname(transcriptPath), "transcript_full.jsonl");
    const fullEntries = parseJsonLines(fullPath);
    if (fullEntries.length > 0) {
      const targetStep = stepIndexOf(entry);
      let match: TranscriptEntry | undefined;
      if (targetStep !== undefined) {
        for (let i = fullEntries.length - 1; i >= 0; i--) {
          const e = fullEntries[i]!;
          if (isPlannerResponse(e) && stepIndexOf(e) === targetStep) {
            match = e;
            break;
          }
        }
      }
      if (!match && latestIdx < fullEntries.length && isPlannerResponse(fullEntries[latestIdx]!)) {
        match = fullEntries[latestIdx];
      }
      if (!match) {
        for (let i = fullEntries.length - 1; i >= 0; i--) {
          if (isPlannerResponse(fullEntries[i]!)) {
            match = fullEntries[i];
            break;
          }
        }
      }
      if (match) entry = match;
    }
  }

  return extractText(entry);
}
