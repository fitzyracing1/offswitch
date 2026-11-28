"""Low-level helpers for the kill file (shared by the library and the CLI)."""

from __future__ import annotations

import getpass
import json
import os
import socket
import time
from typing import Any, Dict, Optional


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001  # pragma: no cover - containers without passwd entries
        return str(os.getuid()) if hasattr(os, "getuid") else "unknown"


def host() -> str:
    try:
        return socket.gethostname()
    except Exception:  # noqa: BLE001  # pragma: no cover
        return "unknown"


def write_kill_file(path: str, source: str, reason: str) -> bool:
    """Create the kill file atomically. Returns False if it already existed."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = {
        "killed_at": now_iso(),
        "source": source,
        "reason": reason,
        "by": actor(),
        "pid": os.getpid(),
    }
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, sort_keys=True) + "\n")
    return True


def read_kill_file(path: str) -> Optional[Dict[str, Any]]:
    """Best-effort parse of the kill file. Empty/garbled files still mean 'killed'."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read(65536).strip()
    except OSError:
        return None
    if not text:
        return {}
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {"reason": text[:200]}
    except ValueError:
        return {"reason": text[:200]}
