#!/usr/bin/env node
/**
 * Build a self-contained copy of the plugin in `dist-plugin/`: manifest,
 * MCP config, hooks, Python hook/wait helpers, rules, skills, README, and
 * the bundled `dist/server.js` with no `node_modules`, `src`, or `test`.
 */
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "dist-plugin");

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "dist"), { recursive: true });

cpSync(join(root, "dist", "server.js"), join(out, "dist", "server.js"));

for (const part of [
  "plugin.json",
  "mcp_config.json",
  "hooks.json",
  "freeq-wait",
  "bin",
  "rules",
  "skills",
  "README.md",
]) {
  cpSync(join(root, part), join(out, part), {
    recursive: true,
    filter: (src) => !/(?:^|[\\/])__pycache__(?:$|[\\/])/.test(src) && !src.endsWith(".pyc"),
  });
}

console.log(`freeq-agy: packed the plugin into ${out}`);
