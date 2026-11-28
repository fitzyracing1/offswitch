"""The human-facing half: kill, reset, heartbeat.

Agent code should not import this module. ``reset`` refuses to run unless a human is
typing at a terminal.
"""

from __future__ import annotations

import os
import signal
import sys
from typing import Callable, List, Optional, Sequence

from ._audit import AuditLog
from ._state import now_iso, write_kill_file

CONFIRM_PHRASE = "I AM A HUMAN, RESUME THE AI"


class ResetRefused(Exception):
    """Reset was refused (not a TTY, wrong phrase, ...)."""


def kill(
    kill_file: str,
    audit_log: Optional[str],
    reason: str = "killed by operator",
    pids: Sequence[int] = (),
) -> bool:
    """Trip the switch. Safe to automate. Returns False if it was already killed."""
    created = write_kill_file(kill_file, "cli", reason)
    notified: List[int] = []
    for pid in pids:
        os.kill(pid, signal.SIGUSR1)
        notified.append(pid)
    if audit_log:
        AuditLog(audit_log).append(
            "kill" if created else "kill-already-on",
            source="cli",
            reason=reason,
            signalled=notified or None,
        )
    return created


def reset(
    kill_file: str,
    audit_log: Optional[str],
    *,
    heartbeat_file: Optional[str] = None,
    isatty: Optional[bool] = None,
    input_fn: Callable[[str], str] = input,
    note: Optional[str] = None,
) -> bool:
    """Resume: remove the kill file. Requires a human at a TTY typing CONFIRM_PHRASE.

    Returns False if the switch was not on. Raises :class:`ResetRefused` otherwise
    when a human can't be confirmed.
    """
    if isatty is None:
        isatty = sys.stdin.isatty() and sys.stdout.isatty()
    if not isatty:
        raise ResetRefused(
            "refusing to reset non-interactively: a human must run `offswitch reset` at a terminal"
        )
    if not os.path.exists(kill_file):
        return False
    typed = input_fn(f"To resume the AI, type exactly: {CONFIRM_PHRASE}\n> ")
    if typed.strip() != CONFIRM_PHRASE:
        if audit_log:
            AuditLog(audit_log).append("reset-refused", source="cli", reason="wrong phrase")
        raise ResetRefused("confirmation phrase did not match; switch stays ON")
    os.remove(kill_file)
    if heartbeat_file:
        beat(heartbeat_file)
    if audit_log:
        AuditLog(audit_log).append("reset", source="cli", reason=note or "human reset")
    return True


def beat(heartbeat_file: str) -> None:
    """Record 'a human is still watching' (touch the heartbeat file)."""
    parent = os.path.dirname(heartbeat_file)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(heartbeat_file, "w", encoding="utf-8") as fh:
        fh.write(now_iso() + "\n")
