import asyncio
import os
import signal
import sys
import time

import pytest

from offswitch import KilledError, OffSwitch
from offswitch._audit import AuditLog


def test_running_when_nothing_set(switch):
    switch.check()
    assert not switch.killed
    assert switch.status().killed is False


def test_kill_file_kills_and_latches_after_delete(switch, paths):
    os.makedirs(paths["dir"])
    open(paths["kill"], "w").close()  # empty file still kills
    with pytest.raises(KilledError) as ei:
        switch.check()
    assert ei.value.source == "file"
    assert "offswitch reset" in str(ei.value)
    os.remove(paths["kill"])  # deleting the file does NOT resume this process
    with pytest.raises(KilledError):
        switch.check()
    assert switch.killed
    # ...but a fresh process (new object) after a human reset starts clean
    OffSwitch(paths["kill"], audit_log=None).check()


def test_killederror_is_not_caught_by_except_exception(switch, paths):
    os.makedirs(paths["dir"])
    open(paths["kill"], "w").close()
    with pytest.raises(KilledError):
        try:
            switch.check()
        except Exception:  # noqa: BLE001
            pytest.fail("KilledError was swallowed by except Exception")


@pytest.mark.parametrize(
    "value,killed",
    [
        ("1", True),
        ("true", True),
        ("stop", True),
        ("0", False),
        ("", False),
        ("false", False),
        ("OFF", False),
    ],
)
def test_env_var(switch, monkeypatch, value, killed):
    monkeypatch.setenv("OFFSWITCH_KILL", value)
    if killed:
        with pytest.raises(KilledError) as ei:
            switch.check()
        assert ei.value.source == "env"
    else:
        switch.check()


def test_env_kill_latches_into_file(switch, monkeypatch, paths):
    monkeypatch.setenv("OFFSWITCH_KILL", "1")
    with pytest.raises(KilledError):
        switch.check()
    assert os.path.exists(paths["kill"])  # other processes now see it too
    monkeypatch.delenv("OFFSWITCH_KILL")
    with pytest.raises(KilledError):
        switch.check()


@pytest.mark.skipif(not hasattr(signal, "SIGUSR1"), reason="needs POSIX signals")
def test_signal_kills(paths):
    sw = OffSwitch(paths["kill"], audit_log=paths["audit"], signals=(signal.SIGUSR1,))
    try:
        sw.check()
        os.kill(os.getpid(), signal.SIGUSR1)
        with pytest.raises(KilledError) as ei:
            sw.check()
        assert ei.value.source == "signal"
        assert "SIGUSR1" in ei.value.reason
    finally:
        sw.close()


@pytest.mark.skipif(not hasattr(signal, "SIGUSR1"), reason="needs POSIX signals")
def test_signal_chains_previous_handler_and_close_restores(paths):
    seen = []
    signal.signal(signal.SIGUSR1, lambda s, f: seen.append(s))
    sw = OffSwitch(paths["kill"], audit_log=None, signals=(signal.SIGUSR1,))
    os.kill(os.getpid(), signal.SIGUSR1)
    assert seen == [signal.SIGUSR1]
    sw.close()
    os.kill(os.getpid(), signal.SIGUSR1)
    assert len(seen) == 2
    signal.signal(signal.SIGUSR1, signal.SIG_DFL)


def test_guard_sync_async_and_both_forms(switch, paths):
    calls = []

    @switch.guard
    def a(x):
        calls.append(x)
        return x * 2

    @switch.guard()
    def b():
        return "b"

    @switch.guard
    async def c():
        return "c"

    assert a(2) == 4 and b() == "b" and asyncio.run(c()) == "c"
    assert a.__name__ == "a"
    with pytest.raises(KilledError):
        switch.kill("test")
    for fn in (lambda: a(3), b):
        with pytest.raises(KilledError):
            fn()
    with pytest.raises(KilledError):
        asyncio.run(c())
    assert calls == [2]  # the guarded body never ran after the kill


def test_context_manager_checks_on_enter_and_exit(switch, paths):
    with switch:
        pass
    with pytest.raises(KilledError), switch:
        os.makedirs(paths["dir"], exist_ok=True)
        open(paths["kill"], "w").close()  # killed mid-block -> surfaces on exit
    with pytest.raises(KilledError), switch:
        raise AssertionError("body must not run")


def test_context_manager_does_not_mask_body_exception(switch):
    with pytest.raises(ValueError), switch:
        raise ValueError("boom")


def test_kill_from_code_is_one_way(switch, paths):
    with pytest.raises(KilledError) as ei:
        switch.kill("agent saw something odd")
    assert ei.value.source == "api"
    assert os.path.exists(paths["kill"])
    assert not hasattr(switch, "reset")


def test_heartbeat(paths):
    sw = OffSwitch(
        paths["kill"], audit_log=paths["audit"], heartbeat_file=paths["hb"], heartbeat_max_age=30
    )
    with pytest.raises(KilledError) as ei:  # missing heartbeat = dead man
        sw.check()
    assert ei.value.source == "heartbeat"

    os.remove(paths["kill"])
    os.makedirs(paths["dir"], exist_ok=True)
    open(paths["hb"], "w").close()
    sw2 = OffSwitch(paths["kill"], audit_log=None, heartbeat_file=paths["hb"], heartbeat_max_age=30)
    sw2.check()  # fresh
    old = time.time() - 120
    os.utime(paths["hb"], (old, old))
    with pytest.raises(KilledError) as ei:
        sw2.check()
    assert "stale" in ei.value.reason


def test_heartbeat_args_must_pair(paths):
    with pytest.raises(ValueError):
        OffSwitch(paths["kill"], heartbeat_file=paths["hb"])


def test_remote_url_must_be_http(paths):
    with pytest.raises(ValueError):
        OffSwitch(paths["kill"], remote_url="file:///etc/passwd")


def test_audit_log_records_and_chain_verifies(switch, paths):
    with pytest.raises(KilledError):
        switch.kill("why not")
    log = AuditLog(paths["audit"])
    events = log.entries()
    assert [e["event"] for e in events] == ["kill"]
    assert events[0]["reason"] == "why not"
    assert log.verify()[0]


def test_audit_log_detects_tampering(paths):
    log = AuditLog(paths["audit"])
    for i in range(3):
        log.append("kill", reason=f"r{i}")
    assert log.verify() == (True, 3, None)
    text = open(paths["audit"]).read().replace("r1", "xx")
    open(paths["audit"], "w").write(text)
    ok, _, err = log.verify()
    assert not ok and "modified" in err
    lines = open(paths["audit"]).read().splitlines()
    open(paths["audit"], "w").write("\n".join([lines[0], lines[2]]) + "\n")
    ok, _, err = log.verify()
    assert not ok and "chain" in err


def test_kill_file_path_is_absolute_even_if_cwd_changes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sw = OffSwitch(".offswitch/KILLED", audit_log=None)
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")
    os.makedirs(tmp_path / ".offswitch")
    open(tmp_path / ".offswitch" / "KILLED", "w").close()
    with pytest.raises(KilledError):
        sw.check()


@pytest.mark.skipif(sys.platform == "win32", reason="posix perms")
def test_unreadable_kill_dir_fails_closed(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root ignores permissions")
    d = tmp_path / "locked"
    d.mkdir()
    sw = OffSwitch(str(d / "KILLED"), audit_log=None)
    d.chmod(0)
    try:
        with pytest.raises(KilledError):
            sw.check()
    finally:
        d.chmod(0o700)
