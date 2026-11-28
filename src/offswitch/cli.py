"""``offswitch`` command line: kill | status | reset | beat | log."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from ._audit import AuditLog
from ._state import read_kill_file
from .admin import ResetRefused, beat, kill, reset
from .core import DEFAULT_ENV_VAR, OffSwitch

EXIT_RUNNING = 0
EXIT_ERROR = 1
EXIT_KILLED = 3
EXIT_REFUSED = 4


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--dir", default=".offswitch", help="state directory (default .offswitch)")
    p.add_argument("--kill-file", help="override <dir>/KILLED")
    p.add_argument("--audit-log", help="override <dir>/audit.log")
    p.add_argument("--heartbeat-file", help="override <dir>/HEARTBEAT")
    p.add_argument("--heartbeat-max-age", type=float, help="seconds before a heartbeat is stale")
    p.add_argument("--env-var", default=DEFAULT_ENV_VAR, help="env var that kills")
    p.add_argument("--remote-url", help="remote kill URL to poll (fails closed)")
    p.add_argument("--remote-timeout", type=float, default=2.0)
    return p


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    parser = argparse.ArgumentParser(
        prog="offswitch", description="Human-controlled, latching AI off switch."
    )
    parser.add_argument("--version", action="version", version=f"offswitch {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("kill", parents=[common], help="turn the switch ON (stop the AI)")
    k.add_argument("-m", "--reason", default="killed by operator")
    k.add_argument("--pid", type=int, action="append", default=[], help="also send SIGUSR1 to PID")
    sub.add_parser("status", parents=[common], help="show state (exit 0 running, 3 killed)")
    r = sub.add_parser("reset", parents=[common], help="resume (human, TTY, typed phrase only)")
    r.add_argument("-m", "--note", help="note for the audit log")
    sub.add_parser("beat", parents=[common], help="touch the dead-man heartbeat file")
    lg = sub.add_parser("log", parents=[common], help="show the audit log and verify its chain")
    lg.add_argument("--no-verify", action="store_true")
    return parser


def _paths(args: argparse.Namespace) -> tuple:
    d = args.dir
    return (
        args.kill_file or os.path.join(d, "KILLED"),
        args.audit_log or os.path.join(d, "audit.log"),
        args.heartbeat_file or os.path.join(d, "HEARTBEAT"),
    )


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    kill_file, audit_log, hb_file = _paths(args)
    out = sys.stdout

    try:
        if args.cmd == "kill":
            created = kill(kill_file, audit_log, args.reason, args.pid)
            print(
                f"AI off switch is ON ({kill_file})" + ("" if created else " [it already was]"),
                file=out,
            )
            return EXIT_KILLED

        if args.cmd == "beat":
            beat(hb_file)
            print(f"heartbeat updated: {hb_file}", file=out)
            return EXIT_RUNNING

        if args.cmd == "reset":
            if os.environ.get(args.env_var, "").strip().lower() not in (
                "",
                "0",
                "false",
                "no",
                "off",
            ):
                print(
                    f"warning: ${args.env_var} is set in this shell; unset it too.", file=sys.stderr
                )
            did = reset(
                kill_file,
                audit_log,
                heartbeat_file=hb_file if args.heartbeat_max_age else None,
                note=args.note,
            )
            print(
                "AI off switch is OFF; restart the agent process."
                if did
                else "not killed; nothing to reset.",
                file=out,
            )
            return EXIT_RUNNING

        if args.cmd == "log":
            log = AuditLog(audit_log)
            for e in log.entries():
                extra = " ".join(f"{k}={e[k]}" for k in ("source", "reason") if k in e)
                who = f"{e.get('actor', '?')}@{e.get('host', '?')}"
                print(f"{e['ts']} {e['event']:<16} {who} {extra}", file=out)
            if not args.no_verify:
                ok, n, err = log.verify()
                print(
                    f"chain: {'OK' if ok else 'BROKEN - ' + str(err)} ({n} entries verified)",
                    file=out,
                )
                return EXIT_RUNNING if ok else EXIT_ERROR
            return EXIT_RUNNING

        # status
        switch = OffSwitch(
            kill_file,
            env_var=args.env_var,
            audit_log=None,
            remote_url=args.remote_url,
            remote_timeout=args.remote_timeout,
            heartbeat_file=hb_file if args.heartbeat_max_age else None,
            heartbeat_max_age=args.heartbeat_max_age,
        )
        st = switch.status()
        if st.killed:
            info = read_kill_file(kill_file) if os.path.exists(kill_file) else None
            print(f"KILLED  source={st.source}  {st.reason}", file=out)
            if info and info.get("killed_at"):
                print(f"since   {info['killed_at']} by {info.get('by', '?')}", file=out)
            return EXIT_KILLED
        print("RUNNING (no kill source active)", file=out)
        return EXIT_RUNNING
    except ResetRefused as exc:
        print(f"offswitch: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except OSError as exc:
        print(f"offswitch: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
