import pytest

from offswitch import OffSwitch


@pytest.fixture
def paths(tmp_path, monkeypatch):
    monkeypatch.delenv("OFFSWITCH_KILL", raising=False)
    d = tmp_path / ".offswitch"
    return {
        "dir": d,
        "kill": str(d / "KILLED"),
        "audit": str(d / "audit.log"),
        "hb": str(d / "HEARTBEAT"),
    }


@pytest.fixture
def switch(paths):
    sw = OffSwitch(paths["kill"], audit_log=paths["audit"])
    yield sw
    sw.close()
