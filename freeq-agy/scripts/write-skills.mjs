#!/usr/bin/env node
/**
 * Generate one Antigravity skill per `/freeq` subcommand (`skills/<name>/SKILL.md`)
 * from `@freeq/harness-kit/commands`, so typing `/freeq` in `agy` lists
 * `/freeq:status`, `/freeq:doctor`, `/freeq:login`, etc., matching `freeq-cc`.
 * Removes any stale skill directory no longer in `COMMANDS`.
 */
import { mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { COMMANDS } from "@freeq/harness-kit/commands";

const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "skills");
mkdirSync(dir, { recursive: true });

const keep = new Set(COMMANDS.map((c) => c.name));
for (const entry of readdirSync(dir)) {
  if (!keep.has(entry)) {
    rmSync(join(dir, entry), { recursive: true, force: true });
  }
}

for (const c of COMMANDS) {
  const hint = c.args.map((a) => (a.required ? `<${a.name}>` : `[${a.name}]`)).join(" ");
  const desc = hint ? `${c.description} (${hint})` : c.description;
  const skillDir = join(dir, c.name);
  mkdirSync(skillDir, { recursive: true });
  writeFileSync(
    join(skillDir, "SKILL.md"),
    [
      "---",
      `name: ${c.name}`,
      `description: ${JSON.stringify(desc)}`,
      "---",
      `freeq has already run \`/freeq:${c.name}\` in the PreInvocation hook and attached its answer as a system message. Show that answer to the user verbatim and nothing else. Do not run any tools. If no answer from freeq is attached, tell the user that the freeq-agy plugin hooks or MCP server do not appear to be running in this session.`,
      "",
    ].join("\n"),
  );
}

console.log(`freeq-agy: wrote ${COMMANDS.length} subcommand skills to skills/`);
