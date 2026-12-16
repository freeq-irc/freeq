"""
Shared Unix-domain-socket discovery for freeq-hook.py and freeq-wait.py.

Note: `freeq-wait` runs inside Antigravity's Linux PID-namespaced sandbox where
host MCP server PIDs are not visible to `os.kill(pid, 0)`. Liveness is therefore
checked by connecting to candidate Unix sockets (`ECONNREFUSED` skips dead ones)
rather than probing host PIDs.
"""
import json
import os
import socket
import stat


def ipc_dir() -> str:
    return os.environ.get("FREEQ_AGY_IPC_DIR") or f"/tmp/freeq-agy-{os.getuid()}"


def candidate_sockets(
    ls_address: str | None,
    conv_id: str | None = None,
    cwd: str | None = None,
) -> list[str]:
    d = ipc_dir()
    try:
        st = os.lstat(d)
    except OSError:
        return []
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid():
        return []

    candidates = []
    try:
        names = os.listdir(d)
    except OSError:
        return []
    for name in names:
        if not name.endswith(".json"):
            continue
        path = os.path.join(d, name)
        try:
            with open(path, "r", encoding="utf-8") as f:
                meta = json.load(f)
        except Exception:
            continue
        if not isinstance(meta, dict):
            continue
        sock_path = meta.get("socketPath")
        if not isinstance(sock_path, str) or not os.path.exists(sock_path):
            continue
        candidates.append(meta)

    if not candidates:
        return []

    candidates.sort(key=lambda m: m.get("startedAt", 0), reverse=True)

    ordered: list[str] = []
    seen: set[str] = set()

    def add(sp: str) -> None:
        if sp not in seen:
            seen.add(sp)
            ordered.append(sp)

    if ls_address:
        for m in candidates:
            if m.get("lsAddress") == ls_address:
                add(m["socketPath"])
        # Never cross-route to a socket belonging to a different LS address.
        unscoped = [m for m in candidates if not m.get("lsAddress")]
        if conv_id:
            for m in unscoped:
                if m.get("conversationId") == conv_id:
                    add(m["socketPath"])
        if cwd:
            for m in unscoped:
                if m.get("cwd") == cwd:
                    add(m["socketPath"])
        return ordered

    if conv_id:
        for m in candidates:
            if m.get("conversationId") == conv_id:
                add(m["socketPath"])
    if cwd:
        for m in candidates:
            if m.get("cwd") == cwd:
                add(m["socketPath"])
    for m in candidates:
        add(m["socketPath"])
    return ordered


def find_socket(
    ls_address: str | None,
    conv_id: str | None = None,
    cwd: str | None = None,
) -> str | None:
    socks = candidate_sockets(ls_address, conv_id=conv_id, cwd=cwd)
    return socks[0] if socks else None


def connect_socket(
    ls_address: str | None,
    conv_id: str | None = None,
    cwd: str | None = None,
    timeout: float | None = None,
) -> socket.socket | None:
    for sock_path in candidate_sockets(ls_address, conv_id=conv_id, cwd=cwd):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if timeout is not None:
            s.settimeout(timeout)
        try:
            s.connect(sock_path)
            return s
        except OSError:
            try:
                s.close()
            except Exception:
                pass
    return None
