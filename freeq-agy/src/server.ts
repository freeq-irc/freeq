#!/usr/bin/env node
/**
 * freeq-agy's entry: the MCP stdio server Antigravity (`agy`) starts for the
 * `freeq` plugin (`mcp_config.json`).
 *
 * Env:
 *   FREEQ_AGY_DIR          overrides the state directory (`~/.freeq/agy`)
 *   FREEQ_AGY_IPC_DIR      overrides the per-UID Unix socket directory
 *   FREEQ_AGY_PROVENANCE   set to "false" or "off" to disable commit/PR provenance
 *   FREEQ_AGY_DEBUG        set to log SDK debug messages to stderr
 *   ANTIGRAVITY_LS_ADDRESS shared by agy across the MCP server and all hooks
 */
import { routeConsoleToStderr } from "@freeq/harness-kit/stdio";

// Before anything that might log: stdout is the MCP transport.
routeConsoleToStderr();

const { homedir } = await import("node:os");
const { dirname, join } = await import("node:path");
const { fileURLToPath } = await import("node:url");
const { StdioServerTransport } = await import("@modelcontextprotocol/sdk/server/stdio.js");
const { setLogger } = await import("@freeq/sdk");
const { createChannel } = await import("./channel.js");

const log = (line: string): void => void process.stderr.write(`${line}\n`);

setLogger({
  error: (m, ...a) => log(`freeq-agy sdk: ${[m, ...a].join(" ")}`),
  warn: (m, ...a) => log(`freeq-agy sdk: ${[m, ...a].join(" ")}`),
  debug: (m, ...a) => {
    if (process.env.FREEQ_AGY_DEBUG) log(`freeq-agy sdk: ${[m, ...a].join(" ")}`);
  },
});

const pluginRoot = process.env.PLUGIN_ROOT || join(dirname(fileURLToPath(import.meta.url)), "..");
const prov = process.env.FREEQ_AGY_PROVENANCE?.trim().toLowerCase();
const channel = await createChannel({
  agentDir: process.env.FREEQ_AGY_DIR || join(homedir(), ".freeq", "agy"),
  lsAddress: process.env.ANTIGRAVITY_LS_ADDRESS,
  ipcDir: process.env.FREEQ_AGY_IPC_DIR,
  waitScriptPath: join(pluginRoot, "freeq-wait"),
  provenance: prov !== "false" && prov !== "off",
  log,
});

let stopping = false;
const stop = async (why: string): Promise<void> => {
  if (stopping) return;
  stopping = true;
  log(`freeq-agy: stopping (${why})`);
  try {
    await channel.stop();
  } finally {
    process.exit(0);
  }
};
process.once("SIGINT", () => void stop("SIGINT"));
process.once("SIGTERM", () => void stop("SIGTERM"));
process.stdin.once("end", () => void stop("stdin closed"));
process.stdin.once("close", () => void stop("stdin closed"));

await channel.server.connect(new StdioServerTransport());
log("freeq-agy: ready");
