#!/usr/bin/env python3
"""
freeq-wait.py — Idle wakeup helper for freeq-agy.

Connects to the running freeq-agy MCP server over its per-UID Unix domain
socket and blocks until a freeq message is delivered. When a message arrives,
prints the framed inbound text to stdout and exits 0 so Antigravity wakes the
session.
"""
import json
import os
import signal
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from freeq_ipc import connect_socket


def main() -> int:
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    ls_address = os.environ.get("ANTIGRAVITY_LS_ADDRESS")
    conv_id = os.environ.get("ANTIGRAVITY_CONVERSATION_ID")
    cwd = os.getcwd()

    deadline = time.monotonic() + 5.0
    s = connect_socket(ls_address, conv_id=conv_id, cwd=cwd)
    while not s and time.monotonic() < deadline:
        time.sleep(0.1)
        s = connect_socket(ls_address, conv_id=conv_id, cwd=cwd)

    if not s:
        sys.stderr.write("freeq-wait: no running freeq-agy server found\n")
        return 1

    try:
        req = {"type": "wait", "lsAddress": ls_address, "conversationId": conv_id, "cwd": cwd}
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))

        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if b"\n" in buf:
                break
        line = buf.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            return 1
        resp = json.loads(line)
        if resp.get("ok") and isinstance(resp.get("content"), str):
            sys.stdout.write(resp["content"])
            if not resp["content"].endswith("\n"):
                sys.stdout.write("\n")
            sys.stdout.flush()
            return 0
        if resp.get("ok") and resp.get("exit"):
            return 0
        return 1
    except Exception as exc:
        sys.stderr.write(f"freeq-wait: {exc}\n")
        return 1
    finally:
        try:
            s.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
