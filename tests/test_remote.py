import http.server
import threading
import time

import pytest

from offswitch import KilledError, OffSwitch


class Stub:
    def __init__(self):
        self.status = 200
        self.body = b'{"killed": false}'
        self.delay = 0.0
        self.hits = 0
        self.headers_seen = []
        stub = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                stub.hits += 1
                stub.headers_seen.append(dict(self.headers))
                time.sleep(stub.delay)
                try:
                    self.send_response(stub.status)
                    self.send_header("Content-Length", str(len(stub.body)))
                    self.end_headers()
                    self.wfile.write(stub.body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/kill"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def stub():
    s = Stub()
    yield s
    s.close()


def mk(paths, stub, **kw):
    kw.setdefault("remote_interval", 0)
    return OffSwitch(paths["kill"], audit_log=paths["audit"], remote_url=stub.url, **kw)


def test_remote_alive(paths, stub):
    mk(paths, stub).check()


@pytest.mark.parametrize("body", [b'{"killed": true}', b"killed", b"STOP\n"])
def test_remote_says_kill(paths, stub, body):
    stub.body = body
    with pytest.raises(KilledError) as ei:
        mk(paths, stub).check()
    assert ei.value.source == "remote"


@pytest.mark.parametrize("body", [b"ok", b"alive\n", b'{"killed": false}'])
def test_remote_plain_alive_words(paths, stub, body):
    stub.body = body
    mk(paths, stub).check()


def test_remote_http_error_fails_closed(paths, stub):
    stub.status = 500
    with pytest.raises(KilledError) as ei:
        mk(paths, stub).check()
    assert "failing closed" in ei.value.reason


def test_remote_garbage_200_fails_closed(paths, stub):
    stub.body = b"<html>captive portal</html>"
    with pytest.raises(KilledError):
        mk(paths, stub).check()


def test_remote_timeout_fails_closed(paths, stub):
    stub.delay = 1.0
    with pytest.raises(KilledError):
        mk(paths, stub, remote_timeout=0.2).check()


def test_remote_unreachable_fails_closed(paths, stub):
    stub.close()
    with pytest.raises(KilledError):
        mk(paths, stub, remote_timeout=0.5).check()


def test_remote_unreachable_fail_open_when_configured(paths, stub):
    stub.close()
    mk(paths, stub, remote_timeout=0.5, remote_fail_closed=False).check()


def test_remote_grace_period(paths, stub):
    stub.status = 500
    sw = mk(paths, stub, remote_grace=0.5)
    sw.check()  # inside grace
    time.sleep(0.6)
    with pytest.raises(KilledError):
        sw.check()


def test_remote_error_latches_by_default_but_can_recover(paths, stub):
    stub.status = 500
    sw = mk(paths, stub)
    with pytest.raises(KilledError):
        sw.check()
    stub.status = 200
    with pytest.raises(KilledError):  # latched
        sw.check()

    stub.status = 500
    sw2 = mk(paths, stub, latch_on_remote_error=False)
    import os

    os.remove(paths["kill"])  # clear the latch file written above
    with pytest.raises(KilledError):
        sw2.check()
    stub.status = 200
    sw2.check()  # recovered: nothing latched


def test_remote_kill_answer_always_latches(paths, stub):
    stub.body = b"killed"
    sw = mk(paths, stub, latch_on_remote_error=False)
    with pytest.raises(KilledError):
        sw.check()
    stub.body = b"ok"
    with pytest.raises(KilledError):
        sw.check()


def test_remote_poll_is_cached_and_sends_headers(paths, stub):
    sw = mk(paths, stub, remote_interval=60, remote_headers={"X-Test": "yes"})
    for _ in range(5):
        sw.check()
    assert stub.hits == 1
    assert stub.headers_seen[0].get("X-Test") == "yes"
