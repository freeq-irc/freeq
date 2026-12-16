/**
 * Local Unix-domain-socket IPC between the `freeq-agy` MCP server and the
 * Python hook (`bin/freeq-hook.py`) and idle waiter (`bin/freeq-wait.py`).
 *
 * Sockets and metadata live in a per-UID directory (`/tmp/freeq-agy-<uid>/`,
 * mode `0700`, verified via `lstat` to be a real directory owned by this UID)
 * with `0600` permissions, keyed by `ANTIGRAVITY_LS_ADDRESS` (with `cwd` and
 * `conversationId` recorded in the metadata file for fallback lookup).
 */
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Server as NetServer, type Socket } from "node:net";
import { join } from "node:path";

export interface IpcMeta {
  pid: number;
  socketPath: string;
  lsAddress?: string;
  cwd?: string;
  conversationId?: string;
  startedAt: number;
}

export interface WaiterHandle {
  deliver: (content: string) => boolean;
  close: () => void;
}

export interface IpcServerOptions {
  /** Override the per-UID directory (mainly for tests). */
  ipcDir?: string;
  /** `ANTIGRAVITY_LS_ADDRESS` of the parent agy language server. */
  lsAddress?: string;
  /** Initial cwd, if known. */
  cwd?: string;
  /** Handle a hook invocation from `bin/freeq-hook.py`. */
  onHook: (event: string, payload: Record<string, unknown>) => Promise<Record<string, unknown>>;
  /**
   * Handle a blocking wait connection from `bin/freeq-wait.py`.
   * Call `handle.deliver(content)` to wake the waiter, or `handle.close()` to
   * end a superseded waiter cleanly. Returns a cleanup callback invoked if the
   * waiter disconnects first.
   */
  onWait: (handle: WaiterHandle) => () => void;
  log: (line: string) => void;
}

export interface IpcServer {
  dir: string;
  socketPath: string;
  metaPath: string;
  updateMeta(patch: Partial<Pick<IpcMeta, "cwd" | "conversationId">>): void;
  close(): Promise<void>;
}

export function defaultIpcDir(): string {
  if (process.env.FREEQ_AGY_IPC_DIR) return process.env.FREEQ_AGY_IPC_DIR;
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  return join("/tmp", `freeq-agy-${uid}`);
}

/**
 * Create (if missing) and verify the per-UID IPC directory: must be a real
 * directory (not a symlink) owned by the current UID, with mode 0700.
 */
export function ensureSecureIpcDir(dir: string): void {
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const st = lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new Error(`freeq-agy IPC dir ${dir} is not a real directory`);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(`freeq-agy IPC dir ${dir} is owned by uid ${st.uid}, expected ${process.getuid()}`);
  }
  chmodSync(dir, 0o700);
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** Remove `.json` / `.sock` pairs whose owning PID is no longer alive. */
export function cleanupStaleSockets(dir: string): void {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of entries) {
    if (!name.endsWith(".json")) continue;
    const metaPath = join(dir, name);
    try {
      const meta = JSON.parse(readFileSync(metaPath, "utf8")) as Partial<IpcMeta>;
      if (typeof meta.pid === "number" && !isPidAlive(meta.pid)) {
        safeUnlink(metaPath);
        if (typeof meta.socketPath === "string") safeUnlink(meta.socketPath);
        else safeUnlink(join(dir, name.replace(/\.json$/, ".sock")));
      }
    } catch {
      /* ignore unreadable/concurrently-removed files */
    }
  }
}

function safeUnlink(path: string): void {
  try {
    unlinkSync(path);
  } catch {
    /* ignore */
  }
}

function socketBaseName(lsAddress: string | undefined, pid: number): string {
  const key = lsAddress ? createHash("sha256").update(lsAddress).digest("hex").slice(0, 16) : "no-ls";
  return `agy-${key}-${pid}`;
}

export async function startIpcServer(opts: IpcServerOptions): Promise<IpcServer> {
  const dir = opts.ipcDir ?? defaultIpcDir();
  ensureSecureIpcDir(dir);
  cleanupStaleSockets(dir);

  const base = socketBaseName(opts.lsAddress, process.pid);
  const socketPath = join(dir, `${base}.sock`);
  const metaPath = join(dir, `${base}.json`);
  safeUnlink(socketPath);

  const meta: IpcMeta = {
    pid: process.pid,
    socketPath,
    ...(opts.lsAddress ? { lsAddress: opts.lsAddress } : {}),
    ...(opts.cwd ? { cwd: opts.cwd } : {}),
    startedAt: Date.now(),
  };

  const writeMeta = (): void => {
    const tmp = `${metaPath}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(meta)}\n`, { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, metaPath);
  };

  const openWaitSockets = new Set<Socket>();

  const server: NetServer = createServer((socket) => {
    let buf = "";
    let handled = false;

    const sendJson = (obj: unknown, end = true): boolean => {
      if (socket.destroyed || !socket.writable) return false;
      try {
        socket.write(`${JSON.stringify(obj)}\n`);
        if (end) socket.end();
        return true;
      } catch {
        return false;
      }
    };

    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      if (handled) return;
      buf += chunk;
      const nl = buf.indexOf("\n");
      if (nl < 0) return;
      handled = true;
      const line = buf.slice(0, nl).trim();
      let req: Record<string, unknown>;
      try {
        req = JSON.parse(line) as Record<string, unknown>;
      } catch {
        sendJson({ ok: false, error: "invalid JSON" });
        return;
      }

      if (req.type === "hook") {
        const event = typeof req.event === "string" ? req.event : "";
        const payload = (req.payload && typeof req.payload === "object" ? req.payload : {}) as Record<string, unknown>;
        void opts
          .onHook(event, payload)
          .then((result) => sendJson({ ok: true, result }))
          .catch((err: Error) => {
            opts.log(`freeq-agy ipc hook error (${event}): ${err.message}`);
            sendJson({ ok: false, error: err.message });
          });
        return;
      }

      if (req.type === "wait") {
        openWaitSockets.add(socket);
        let closed = false;
        const deliver = (content: string): boolean => {
          if (closed) return false;
          closed = true;
          openWaitSockets.delete(socket);
          return sendJson({ ok: true, content });
        };
        const close = (): void => {
          if (closed) return;
          closed = true;
          openWaitSockets.delete(socket);
          sendJson({ ok: true, exit: true });
        };
        const cleanup = opts.onWait({ deliver, close });
        const onDrop = (): void => {
          if (closed) return;
          closed = true;
          openWaitSockets.delete(socket);
          cleanup();
        };
        socket.once("close", onDrop);
        socket.once("error", onDrop);
        return;
      }

      sendJson({ ok: false, error: `unknown request type: ${String(req.type)}` });
    });

    socket.on("error", () => {
      openWaitSockets.delete(socket);
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      server.off("error", reject);
      chmodSync(socketPath, 0o600);
      writeMeta();
      resolve();
    });
  });

  return {
    dir,
    socketPath,
    metaPath,
    updateMeta(patch) {
      let changed = false;
      if (patch.cwd && patch.cwd !== meta.cwd) {
        meta.cwd = patch.cwd;
        changed = true;
      }
      if (patch.conversationId && patch.conversationId !== meta.conversationId) {
        meta.conversationId = patch.conversationId;
        changed = true;
      }
      if (changed) writeMeta();
    },
    async close() {
      for (const s of openWaitSockets) {
        try {
          if (!s.destroyed && s.writable) {
            s.write(`${JSON.stringify({ ok: true, exit: true })}\n`);
            s.end();
          }
        } catch {
          /* ignore */
        }
      }
      openWaitSockets.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      safeUnlink(socketPath);
      safeUnlink(metaPath);
      safeUnlink(`${metaPath}.tmp`);
    },
  };
}
