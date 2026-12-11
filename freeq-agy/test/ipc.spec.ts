import { execFile, spawn } from "node:child_process";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import { startIpcServer } from "../src/ipc.js";

const pkgRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const hookScript = join(pkgRoot, "bin", "freeq-hook.py");
const waitScript = join(pkgRoot, "freeq-wait");

const dirs: string[] = [];
function tempIpcDir(): string {
  const d = mkdtempSync(join(tmpdir(), "freeq-agy-ipc-"));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("Unix socket IPC (hook.py + freeq-wait)", () => {
  it("enforces 0700 dir, 0600 socket/meta, cleans stale PIDs, and bridges hook + wait", async () => {
    const ipcDir = tempIpcDir();
    // Plant a stale metadata file for a non-existent PID.
    writeFileSync(
      join(ipcDir, "agy-stale-999999.json"),
      JSON.stringify({ pid: 999999, socketPath: join(ipcDir, "agy-stale-999999.sock"), startedAt: 1 }),
    );

    const seenHooks: Array<{ event: string; payload: Record<string, unknown> }> = [];
    let activeWaiter: { deliver: (content: string) => boolean; close: () => void } | undefined;

    const ipc = await startIpcServer({
      ipcDir,
      lsAddress: "127.0.0.1:42424",
      onHook: async (event, payload) => {
        seenHooks.push({ event, payload });
        return { decision: "allow" };
      },
      onWait: (handle) => {
        if (activeWaiter) activeWaiter.close();
        activeWaiter = handle;
        return () => {
          if (activeWaiter === handle) activeWaiter = undefined;
        };
      },
      log: () => {},
    });

    try {
      // Permissions check
      expect(statSync(ipcDir).mode & 0o777).toBe(0o700);
      expect(statSync(ipc.socketPath).mode & 0o777).toBe(0o600);
      expect(statSync(ipc.metaPath).mode & 0o777).toBe(0o600);

      // 1. Test bin/freeq-hook.py (async so this process's event loop serves the Unix socket)
      const hookOut = await new Promise<string>((resolve, reject) => {
        const child = execFile(
          "/usr/bin/python3",
          ["-B", hookScript, "PreToolUse"],
          {
            env: { ...process.env, FREEQ_AGY_IPC_DIR: ipcDir, ANTIGRAVITY_LS_ADDRESS: "127.0.0.1:42424" },
            encoding: "utf8",
          },
          (err, stdout) => (err ? reject(err) : resolve(stdout)),
        );
        child.stdin?.end(JSON.stringify({ hookEventName: "PreToolUse", cwd: "/repo" }));
      });
      expect(JSON.parse(hookOut)).toEqual({ decision: "allow" });
      expect(seenHooks).toEqual([{ event: "PreToolUse", payload: { hookEventName: "PreToolUse", cwd: "/repo" } }]);

      // 2. Test freeq-wait (which execs /usr/bin/python3 -B bin/freeq-wait.py)
      const waiterProc = spawn(waitScript, [], {
        env: { ...process.env, FREEQ_AGY_IPC_DIR: ipcDir, ANTIGRAVITY_LS_ADDRESS: "127.0.0.1:42424" },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      waiterProc.stdout.on("data", (d) => (stdout += String(d)));

      const deadline = Date.now() + 5000;
      while (!activeWaiter && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(activeWaiter).toBeDefined();
      expect(activeWaiter!.deliver("[freeq — DM from chad]\nhello from ipc")).toBe(true);

      const exitCode = await new Promise<number | null>((resolve) => waiterProc.once("exit", resolve));
      expect(exitCode).toBe(0);
      expect(stdout.trim()).toBe("[freeq — DM from chad]\nhello from ipc");
    } finally {
      await ipc.close();
    }
  });

  it("never cross-routes a hook or waiter to a different ANTIGRAVITY_LS_ADDRESS", async () => {
    const ipcDir = tempIpcDir();
    const seenHooks: string[] = [];
    let waiterConnected = false;

    const ipc = await startIpcServer({
      ipcDir,
      lsAddress: "localhost:1111",
      cwd: "/repo",
      onHook: async (event) => {
        seenHooks.push(event);
        return { decision: "allow" };
      },
      onWait: () => {
        waiterConnected = true;
        return () => {};
      },
      log: () => {},
    });

    try {
      // Hook for a different LS address must NOT hit localhost:1111; it fails open with {}.
      const hookOut = await new Promise<string>((resolve, reject) => {
        const child = execFile(
          "/usr/bin/python3",
          ["-B", hookScript, "PreToolUse"],
          {
            env: { ...process.env, FREEQ_AGY_IPC_DIR: ipcDir, ANTIGRAVITY_LS_ADDRESS: "localhost:2222" },
            encoding: "utf8",
          },
          (err, stdout) => (err ? reject(err) : resolve(stdout)),
        );
        child.stdin?.end(JSON.stringify({ hookEventName: "PreToolUse", cwd: "/repo" }));
      });
      expect(JSON.parse(hookOut)).toEqual({});
      expect(seenHooks).toEqual([]);

      // Waiter for localhost:2222 must NOT connect to localhost:1111 (verify via Python find_socket directly).
      const found = await new Promise<string>((resolve, reject) => {
        execFile(
          "/usr/bin/python3",
          [
            "-B",
            "-c",
            `import sys; sys.path.insert(0, ${JSON.stringify(join(pkgRoot, "bin"))}); from freeq_ipc import find_socket; print(repr(find_socket("localhost:2222", cwd="/repo")))`,
          ],
          { env: { ...process.env, FREEQ_AGY_IPC_DIR: ipcDir }, encoding: "utf8" },
          (err, stdout) => (err ? reject(err) : resolve(stdout.trim())),
        );
      });
      expect(found).toBe("None");
      expect(waiterConnected).toBe(false);
    } finally {
      await ipc.close();
    }
  });

  it("connects across PID namespaces when metadata pid is invisible to the waiter", async () => {
    const ipcDir = tempIpcDir();
    let activeWaiter: { deliver: (content: string) => boolean; close: () => void } | undefined;

    const ipc = await startIpcServer({
      ipcDir,
      cwd: "/repo-ns",
      onHook: async () => ({}),
      onWait: (handle) => {
        activeWaiter = handle;
        return () => {
          if (activeWaiter === handle) activeWaiter = undefined;
        };
      },
      log: () => {},
    });

    try {
      // Simulate PID-namespaced sandbox where the host PID in metadata does not exist.
      writeFileSync(
        ipc.metaPath,
        JSON.stringify({
          pid: 999998,
          socketPath: ipc.socketPath,
          cwd: "/repo-ns",
          conversationId: "conv-ns",
          startedAt: Date.now(),
        }),
        { mode: 0o600 },
      );

      const waiterProc = spawn(waitScript, [], {
        env: {
          ...process.env,
          FREEQ_AGY_IPC_DIR: ipcDir,
          ANTIGRAVITY_CONVERSATION_ID: "conv-ns",
        },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      waiterProc.stdout.on("data", (d) => (stdout += String(d)));

      const deadline = Date.now() + 5000;
      while (!activeWaiter && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(activeWaiter).toBeDefined();
      expect(activeWaiter!.deliver("hello across pid ns")).toBe(true);

      const exitCode = await new Promise<number | null>((resolve) => waiterProc.once("exit", resolve));
      expect(exitCode).toBe(0);
      expect(stdout.trim()).toBe("hello across pid ns");
    } finally {
      await ipc.close();
    }
  });
});
