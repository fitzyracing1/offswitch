"""Append-only, hash-chained audit log (JSON lines).

Each entry carries the SHA-256 of the previous entry, so edits or deletions in the
middle of the file are detectable with :meth:`AuditLog.verify`. This is *tamper
evidence*, not tamper *prevention*: on Linux you can additionally ``chattr +a`` the
file (as root) so even its owner can only append.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Tuple

from ._state import actor, host, now_iso

GENESIS = "0" * 64


def _digest(prev: str, entry: Dict[str, Any]) -> str:
    body = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str) -> None:
        self.path = os.path.abspath(path)

    def _last_hash(self) -> str:
        try:
            with open(self.path, "rb") as fh:
                lines = [ln for ln in fh.read().splitlines() if ln.strip()]
        except FileNotFoundError:
            return GENESIS
        if not lines:
            return GENESIS
        try:
            return str(json.loads(lines[-1])["hash"])
        except (ValueError, KeyError, TypeError):
            return GENESIS

    def append(self, event: str, **fields: Any) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "ts": now_iso(),
            "event": event,
            "actor": actor(),
            "host": host(),
            "pid": os.getpid(),
        }
        entry.update({k: v for k, v in fields.items() if v is not None})
        prev = self._last_hash()
        entry["prev"] = prev
        entry["hash"] = _digest(prev, {k: v for k, v in entry.items() if k != "hash"})
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, line)  # single O_APPEND write
        finally:
            os.close(fd)
        return entry

    def entries(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            with open(self.path, encoding="utf-8") as fh:
                for raw in fh:
                    raw = raw.strip()
                    if raw:
                        out.append(json.loads(raw))
        except FileNotFoundError:
            pass
        return out

    def verify(self) -> Tuple[bool, int, Optional[str]]:
        """Return ``(ok, entries_checked, error_message)``."""
        prev = GENESIS
        count = 0
        try:
            entries = self.entries()
        except ValueError as exc:
            return False, 0, f"unparseable line: {exc}"
        for i, entry in enumerate(entries, start=1):
            if entry.get("prev") != prev:
                return False, count, f"entry {i}: chain broken (entry removed or reordered)"
            expected = _digest(prev, {k: v for k, v in entry.items() if k != "hash"})
            if entry.get("hash") != expected:
                return False, count, f"entry {i}: contents were modified"
            prev = expected
            count = i
        return True, count, None
