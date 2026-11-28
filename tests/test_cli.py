import os
import pty
import subprocess
import sys

import pytest

from offswitch import cli
from offswitch.admin import CONFIRM_PHRASE, ResetRefused, kill, reset

PY = [sys.executable, "-m", "offswitch"]


def run(args, cwd, stdin=subprocess.DEVNULL, env=None):
    e = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src")}
    e.pop("OFFSWITCH_KILL", None)
    e.update(env or {})
    return subprocess.run(
        PY + args, cwd=cwd, stdin=stdin, capture_output=True, text=True, env=e, timeout=30
    )


def test_kill_status_reset_flow(tmp_path):
    r = run(["status"], tmp_path)
    assert r.returncode == 0 and "RUNNING" in r.stdout

    r = run(["kill", "-m", "agent went rogue"], tmp_path)
    assert r.returncode == cli.EXIT_KILLED
    assert (tmp_path / ".offswitch" / "KILLED").exists()

    r = run(["status"], tmp_path)
    assert r.returncode == cli.EXIT_KILLED
    assert "agent went rogue" in r.stdout

    # non-interactive reset is refused and changes nothing
    r = run(["reset"], tmp_path)
    assert r.returncode == cli.EXIT_REFUSED
    assert "non-interactively" in r.stderr
    assert (tmp_path / ".offswitch" / "KILLED").exists()


def test_env_var_shows_in_status(tmp_path):
    r = run(["status"], tmp_path, env={"OFFSWITCH_KILL": "1"})
    assert r.returncode == cli.EXIT_KILLED and "env" in r.stdout


def _run_on_pty(args, cwd, typed):
    """Run the CLI with a real pseudo-terminal as stdin/stdout, 'typing' `typed`."""
    master, slave = pty.openpty()
    e = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src")}
    e.pop("OFFSWITCH_KILL", None)
    proc = subprocess.Popen(PY + args, cwd=cwd, stdin=slave, stdout=slave, stderr=slave, env=e)
    os.close(slave)
    os.write(master, (typed + "\n").encode())
    code = proc.wait(timeout=30)
    out = b""
    try:
        while True:
            chunk = os.read(master, 4096)
            if not chunk:
                break
            out += chunk
    except OSError:
        pass
    os.close(master)
    return code, out.decode(errors="replace")


@pytest.mark.skipif(sys.platform == "win32", reason="needs a pty")
def test_reset_on_tty_requires_phrase(tmp_path):
    run(["kill"], tmp_path)
    code, out = _run_on_pty(["reset"], tmp_path, "yes please")
    assert code == cli.EXIT_REFUSED
    assert (tmp_path / ".offswitch" / "KILLED").exists()

    code, out = _run_on_pty(["reset"], tmp_path, CONFIRM_PHRASE)
    assert code == 0, out
    assert not (tmp_path / ".offswitch" / "KILLED").exists()
    assert run(["status"], tmp_path).returncode == 0

    log = run(["log"], tmp_path)
    assert log.returncode == 0 and "chain: OK" in log.stdout
    for event in ("kill", "reset-refused", "reset"):
        assert event in log.stdout


def test_admin_reset_refuses_without_tty(tmp_path):
    kf, al = str(tmp_path / "K"), str(tmp_path / "a.log")
    kill(kf, al, "x")
    with pytest.raises(ResetRefused):
        reset(kf, al, isatty=False)
    with pytest.raises(ResetRefused):
        reset(kf, al, isatty=True, input_fn=lambda _: "nope")
    assert os.path.exists(kf)
    assert reset(kf, al, isatty=True, input_fn=lambda _: CONFIRM_PHRASE) is True
    assert reset(kf, al, isatty=True, input_fn=lambda _: "") is False  # nothing to reset


def test_heartbeat_via_cli(tmp_path):
    flags = ["--heartbeat-max-age", "60"]
    r = run(["status"] + flags, tmp_path)
    assert r.returncode == cli.EXIT_KILLED and "heartbeat" in r.stdout
    assert run(["beat"], tmp_path).returncode == 0
    assert run(["status"] + flags, tmp_path).returncode == 0


def test_kill_signals_pid(tmp_path):
    import signal
    import time

    code = (
        "import signal,time,sys;"
        "from offswitch import OffSwitch;"
        f"s=OffSwitch({str(tmp_path / 'X')!r},audit_log=None,signals=(signal.SIGUSR1,));"
        "print('ready',flush=True);"
        "[time.sleep(0.05) or s.check() for _ in range(200)]"
    )
    env = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src")}
    p = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert p.stdout.readline().strip() == "ready"
    time.sleep(0.2)
    assert run(["kill", "--pid", str(p.pid)], tmp_path).returncode == cli.EXIT_KILLED
    p.wait(timeout=15)
    assert p.returncode != 0
    assert "AI off switch is ON" in p.stderr.read()
    assert hasattr(signal, "SIGUSR1")
