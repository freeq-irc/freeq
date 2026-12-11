#!/usr/bin/env node
/**
 * Smoke test of the built entry, as agy starts it: run `dist/server.js` over
 * stdio with an empty state directory, send `initialize` and `tools/list`,
 * and verify that stdout carried nothing but JSON-RPC and that `freeq` and
 * `freeq_room` are listed. Exits non-zero on failure.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const entry = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "server.js");
const dir = mkdtempSync(join(process.env.SMOKE_DIR ?? tmpdir(), "freeq-agy-smoke-"));
const ipcDir = join(dir, "ipc");

const child = spawn(process.execPath, [entry], {
  env: {
    ...process.env,
    FREEQ_AGY_DIR: dir,
    FREEQ_AGY_IPC_DIR: ipcDir,
    ANTIGRAVITY_LS_ADDRESS: "127.0.0.1:59999",
  },
  stdio: ["pipe", "pipe", "pipe"],
});
const exited = new Promise((r) => child.once("exit", r));
let stdout = "";
let stderr = "";
child.stdout.on("data", (d) => (stdout += String(d)));
child.stderr.on("data", (d) => (stderr += String(d)));

child.stdin.write(
  `${JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "freeq-agy-smoke", version: "0" },
    },
  })}\n`,
);

const waitFor = async (needle) => {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline && !stdout.includes(needle)) {
    await new Promise((r) => setTimeout(r, 50));
  }
};

await waitFor('"id":1');
child.stdin.write(
  `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: {} })}\n` +
    `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })}\n`,
);
await waitFor('"id":2');
await new Promise((r) => setTimeout(r, 300));
child.stdin.end();
await exited;

const fail = (why) => {
  rmSync(dir, { recursive: true, force: true });
  console.error(`freeq-agy smoke: FAIL — ${why}\n--- stdout\n${stdout}\n--- stderr\n${stderr}`);
  process.exit(1);
};

const lines = stdout.split("\n").filter((l) => l.trim());
let init;
let list;
for (const line of lines) {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    fail(`stdout carried a line that is not JSON: ${line.slice(0, 120)}`);
  }
  if (msg.jsonrpc !== "2.0") fail(`stdout carried JSON that is not JSON-RPC: ${line.slice(0, 120)}`);
  if (msg.id === 1) init = msg;
  if (msg.id === 2) list = msg;
}
if (!init) fail("no answer to initialize");
if (!list) fail("no answer to tools/list");
const names = (list.result?.tools ?? []).map((t) => t.name).sort();
if (!names.includes("freeq") || !names.includes("freeq_room")) {
  fail(`expected tools freeq and freeq_room, got: ${JSON.stringify(names)}`);
}

rmSync(dir, { recursive: true, force: true });
console.log(`freeq-agy smoke: ok — ${lines.length} JSON-RPC line(s) on stdout, tools: ${names.join(", ")}`);
