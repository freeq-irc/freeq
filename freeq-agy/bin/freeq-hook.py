#!/usr/bin/env python3
"""
freeq-hook.py — Antigravity lifecycle hook bridge to the freeq-agy MCP server.

Reads the hook's camelCase JSON payload from stdin, forwards it over the
per-UID Unix domain socket to the running freeq-agy server, and writes the
strict protojson hook result to stdout. Fails open with `{}` if the server
is unreachable.
"""
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from freeq_ipc import connect_socket


def call_server(s: socket.socket, req: dict) -> dict | None:
    try:
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))
        chunks = []
        while True:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        line = b"".join(chunks).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            return None
        return json.loads(line)
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}

    event = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else str(payload.get("hookEventName") or "")
    ls_address = os.environ.get("ANTIGRAVITY_LS_ADDRESS")
    conv_id = payload.get("conversationId") if isinstance(payload.get("conversationId"), str) else None
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None

    # PreInvocation runs /freeq subcommands including `/freeq authorize verify`
    # (which waits up to 20s for server provenance).
    timeout = 35.0 if event == "PreInvocation" else 15.0

    # On SessionStart, give the MCP server a brief window to finish binding its socket.
    deadline = time.monotonic() + (1.5 if event == "SessionStart" else 0.1)
    sock = connect_socket(ls_address, conv_id=conv_id, cwd=cwd, timeout=timeout)
    while not sock and time.monotonic() < deadline:
        time.sleep(0.05)
        sock = connect_socket(ls_address, conv_id=conv_id, cwd=cwd, timeout=timeout)

    if not sock:
        sys.stdout.write("{}\n")
        return 0

    resp = call_server(sock, {"type": "hook", "event": event, "payload": payload})
    if resp and resp.get("ok") and isinstance(resp.get("result"), dict):
        sys.stdout.write(json.dumps(resp["result"]) + "\n")
    else:
        sys.stdout.write("{}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
