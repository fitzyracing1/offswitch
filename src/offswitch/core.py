"""The AI-facing half: read the switch, never reset it."""

from __future__ import annotations

import functools
import inspect
import json
import os
import signal
import threading
import time
import urllib.error
import urllib.request
import warnings
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple, TypeVar, overload
from urllib.parse import urlparse

from ._audit import AuditLog
from ._state import now_iso, read_kill_file, write_kill_file

F = TypeVar("F", bound=Callable[..., Any])

DEFAULT_KILL_FILE = ".offswitch/KILLED"
DEFAULT_AUDIT_LOG = ".offswitch/audit.log"
DEFAULT_ENV_VAR = "OFFSWITCH_KILL"

_FALSY = {"", "0", "false", "no", "off", "n", "f"}
_REMOTE_KILL = {"kill", "killed", "stop", "stopped", "off", "dead", "1", "true", "yes"}
_REMOTE_GO = {"ok", "alive", "run", "running", "on", "go", "0", "false", "no"}


class KilledError(BaseException):
    """Raised when the off switch is ON.

    Deliberately a ``BaseException`` (like ``KeyboardInterrupt``): an agent loop with a
    broad ``except Exception`` must not be able to swallow a kill by accident. Catch it
    explicitly, and only to clean up and exit.
    """

    def __init__(self, reason: str, source: str, killed_at: Optional[str] = None) -> None:
        self.reason = reason
        self.source = source
        self.killed_at = killed_at
        super().__init__(
            f"AI off switch is ON (source: {source}): {reason}. "
            "This process must stop. Only a human can resume it: run `offswitch reset` "
            "on a terminal, then restart the process."
        )


@dataclass(frozen=True)
class Status:
    killed: bool
    source: Optional[str] = None
    reason: Optional[str] = None
    killed_at: Optional[str] = None
    latched: bool = False


# (source, reason, latch?)
_Verdict = Tuple[str, str, bool]


class OffSwitch:
    """A latching, fail-closed kill switch that code reads but cannot reset.

    Any single source can kill: kill file, environment variable, signal, remote URL,
    or a stale human heartbeat. Once killed, this object stays killed for the life of
    the process (even if the file is later deleted). A new process starts clean only
    after a human has run ``offswitch reset``.
    """

    def __init__(
        self,
        kill_file: Optional[str] = DEFAULT_KILL_FILE,
        *,
        env_var: Optional[str] = DEFAULT_ENV_VAR,
        signals: Sequence[int] = (),
        audit_log: Optional[str] = DEFAULT_AUDIT_LOG,
        remote_url: Optional[str] = None,
        remote_timeout: float = 2.0,
        remote_interval: float = 5.0,
        remote_fail_closed: bool = True,
        remote_grace: float = 0.0,
        remote_headers: Optional[Mapping[str, str]] = None,
        latch_on_remote_error: bool = True,
        heartbeat_file: Optional[str] = None,
        heartbeat_max_age: Optional[float] = None,
    ) -> None:
        """
        Args:
            kill_file: Path whose existence means "killed". ``None`` disables it.
                Resolved to an absolute path now, so ``chdir`` can't redirect it.
            env_var: Environment variable; any value except ""/0/false/no/off kills.
            signals: Signals that kill, e.g. ``(signal.SIGUSR1,)``. Handlers are only
                installed from the main thread. Default: none (opt in).
            audit_log: JSONL audit log path (``None`` disables).
            remote_url: Optional http(s) URL to poll. ``200`` with JSON
                ``{"killed": false}`` or a plain body like ``ok`` means keep going;
                ``{"killed": true}`` / ``killed`` means stop.
            remote_timeout: Per-request timeout in seconds.
            remote_interval: Minimum seconds between polls (result is cached).
            remote_fail_closed: If True (default) an unreachable / erroring / unparseable
                remote counts as killed.
            remote_grace: Seconds of continuous remote failure tolerated before
                failing closed (default 0 = none).
            remote_headers: Extra request headers (e.g. auth). Never hard-code secrets.
            latch_on_remote_error: If True (default) a fail-closed remote error latches
                the kill. If False it blocks while unreachable but recovers on its own.
            heartbeat_file: File a human touches (``offswitch beat``) to say "still here".
            heartbeat_max_age: Seconds. Missing or older-than-this heartbeat kills.
        """
        self.kill_file = os.path.abspath(kill_file) if kill_file else None
        self.env_var = env_var
        self.audit = AuditLog(audit_log) if audit_log else None
        self.remote_url = remote_url
        self.remote_timeout = float(remote_timeout)
        self.remote_interval = float(remote_interval)
        self.remote_fail_closed = remote_fail_closed
        self.remote_grace = float(remote_grace)
        self.remote_headers = dict(remote_headers or {})
        self.latch_on_remote_error = latch_on_remote_error
        self.heartbeat_file = os.path.abspath(heartbeat_file) if heartbeat_file else None
        self.heartbeat_max_age = heartbeat_max_age

        if remote_url is not None and urlparse(remote_url).scheme not in ("http", "https"):
            raise ValueError("remote_url must be an http:// or https:// URL")
        if (heartbeat_file is None) != (heartbeat_max_age is None):
            raise ValueError("heartbeat_file and heartbeat_max_age must be set together")

        self._lock = threading.RLock()
        self._latched: Optional[Status] = None
        self._signal_reason: Optional[str] = None
        self._prev_handlers: Dict[int, Any] = {}
        self._remote_polled_at: Optional[float] = None
        self._remote_verdict: Optional[_Verdict] = None
        self._remote_first_failure: Optional[float] = None
        self.signals = tuple(signals)
        self._install_signals()

    # ------------------------------------------------------------------ signals
    def _install_signals(self) -> None:
        if not self.signals:
            return
        if threading.current_thread() is not threading.main_thread():
            warnings.warn(
                "OffSwitch: signal handlers can only be installed from the main thread; "
                "signals are NOT active.",
                RuntimeWarning,
                stacklevel=3,
            )
            return
        for signum in self.signals:
            self._prev_handlers[signum] = signal.signal(signum, self._on_signal)

    def _on_signal(self, signum: int, frame: Any) -> None:
        try:
            name = signal.Signals(signum).name
        except ValueError:  # pragma: no cover
            name = str(signum)
        self._signal_reason = f"received {name}"  # latched on the next check()
        prev = self._prev_handlers.get(signum)
        if callable(prev):
            prev(signum, frame)

    def close(self) -> None:
        """Restore previous signal handlers. Does NOT un-kill anything."""
        if threading.current_thread() is threading.main_thread():
            for signum, prev in self._prev_handlers.items():
                if prev is not None:
                    signal.signal(signum, prev)
        self._prev_handlers.clear()

    # ---------------------------------------------------------------- evaluation
    def _file_verdict(self) -> Optional[_Verdict]:
        if not self.kill_file:
            return None
        try:
            os.stat(self.kill_file)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:  # can't tell -> fail closed
            return ("file", f"cannot stat kill file {self.kill_file}: {exc}", True)
        info = read_kill_file(self.kill_file) or {}
        why = info.get("reason")
        reason = f"kill file {self.kill_file} exists"
        return ("file", f"{reason} ({why})" if why else reason, True)

    def _env_verdict(self) -> Optional[_Verdict]:
        if not self.env_var:
            return None
        value = os.environ.get(self.env_var)
        if value is not None and value.strip().lower() not in _FALSY:
            return ("env", f"environment variable {self.env_var}={value!r} is set", True)
        return None

    def _signal_verdict(self) -> Optional[_Verdict]:
        if self._signal_reason:
            return ("signal", self._signal_reason, True)
        return None

    def _heartbeat_verdict(self) -> Optional[_Verdict]:
        if not self.heartbeat_file or self.heartbeat_max_age is None:
            return None
        try:
            age = time.time() - os.stat(self.heartbeat_file).st_mtime
        except FileNotFoundError:
            return ("heartbeat", f"no human heartbeat file at {self.heartbeat_file}", True)
        except OSError as exc:
            return ("heartbeat", f"cannot read heartbeat file: {exc}", True)
        if age > self.heartbeat_max_age:
            return (
                "heartbeat",
                f"human heartbeat is stale ({age:.0f}s old, max {self.heartbeat_max_age:g}s)",
                True,
            )
        if age < -60:
            return ("heartbeat", "heartbeat timestamp is in the future (clock skew?)", True)
        return None

    def _fetch_remote(self) -> Optional[bool]:
        """Return True=killed, False=alive; raise on any error/unrecognised answer."""
        if not self.remote_url:  # pragma: no cover
            raise RuntimeError("no remote_url configured")
        req = urllib.request.Request(self.remote_url, headers=self.remote_headers)  # noqa: S310
        # scheme is validated to http/https in __init__
        with urllib.request.urlopen(req, timeout=self.remote_timeout) as resp:  # noqa: S310
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            text = resp.read(65536).decode("utf-8", errors="replace").strip()
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("killed"), bool):
            return bool(data["killed"])
        word = text.lower()
        if word in _REMOTE_KILL:
            return True
        if word in _REMOTE_GO:
            return False
        raise RuntimeError(f"unrecognised response {text[:60]!r}")

    def _remote_check(self) -> Optional[_Verdict]:
        if not self.remote_url:
            return None
        now = time.monotonic()
        if (
            self._remote_polled_at is not None
            and now - self._remote_polled_at < self.remote_interval
        ):
            return self._remote_verdict
        verdict: Optional[_Verdict] = None
        try:
            if self._fetch_remote():
                verdict = ("remote", f"remote {self.remote_url} says killed", True)
            self._remote_first_failure = None
        except Exception as exc:  # noqa: BLE001 - every failure mode is handled the same
            if self._remote_first_failure is None:
                self._remote_first_failure = now
            if self.remote_fail_closed and now - self._remote_first_failure >= self.remote_grace:
                err = getattr(exc, "reason", exc)
                verdict = (
                    "remote",
                    f"remote {self.remote_url} unreachable or invalid ({err}); failing closed",
                    self.latch_on_remote_error,
                )
        self._remote_polled_at = now
        self._remote_verdict = verdict
        return verdict

    def _evaluate(self) -> Optional[_Verdict]:
        for probe in (
            self._file_verdict,
            self._env_verdict,
            self._signal_verdict,
            self._heartbeat_verdict,
            self._remote_check,
        ):
            verdict = probe()
            if verdict:
                return verdict
        return None

    # ----------------------------------------------------------------- latching
    def _latch(self, source: str, reason: str) -> Status:
        status = Status(True, source, reason, now_iso(), latched=True)
        self._latched = status
        created = False
        if self.kill_file and source != "file":
            try:
                created = write_kill_file(self.kill_file, source, reason)
            except OSError as exc:
                warnings.warn(
                    f"OffSwitch: could not write kill file: {exc}", RuntimeWarning, stacklevel=2
                )
        self._audit("kill" if (source != "file" or created) else "kill-observed", source, reason)
        return status

    def _audit(self, event: str, source: str, reason: str) -> None:
        if not self.audit:
            return
        try:
            self.audit.append(event, source=source, reason=reason)
        except OSError as exc:
            warnings.warn(
                f"OffSwitch: could not write audit log: {exc}", RuntimeWarning, stacklevel=2
            )

    # --------------------------------------------------------------- public API
    def status(self) -> Status:
        """Report the current state. Does not raise and does not latch anything new."""
        with self._lock:
            if self._latched:
                return self._latched
            verdict = self._evaluate()
            if verdict:
                return Status(True, verdict[0], verdict[1], now_iso(), latched=False)
            return Status(False)

    @property
    def killed(self) -> bool:
        """True if the switch is ON (non-raising convenience for loops)."""
        return self.status().killed

    def check(self) -> None:
        """Raise :class:`KilledError` if the switch is ON; otherwise return."""
        with self._lock:
            if self._latched:
                st = self._latched
            else:
                verdict = self._evaluate()
                if not verdict:
                    return
                source, reason, latch = verdict
                st = self._latch(source, reason) if latch else Status(True, source, reason)
        raise KilledError(st.reason or "killed", st.source or "unknown", st.killed_at)

    def kill(self, reason: str = "killed by program") -> None:
        """Turn the switch ON from code (e.g. the agent tripping itself). One-way."""
        with self._lock:
            if not self._latched:
                self._latch("api", reason)
        self.check()

    def __enter__(self) -> OffSwitch:
        self.check()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc_type is None:
            self.check()  # a kill that landed mid-block surfaces instead of passing silently
        return False

    @overload
    def guard(self, func: F) -> F: ...
    @overload
    def guard(self, func: None = None) -> Callable[[F], F]: ...

    def guard(self, func: Optional[F] = None) -> Any:
        """Decorator: check the switch before every call (sync or async).

        Works bare (``@switch.guard``) or called (``@switch.guard()``).
        """

        def decorate(fn: F) -> F:
            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def awrapper(*args: Any, **kwargs: Any) -> Any:
                    self.check()
                    return await fn(*args, **kwargs)

                return awrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                self.check()
                return fn(*args, **kwargs)

            return wrapper  # type: ignore[return-value]

        return decorate(func) if func is not None else decorate
