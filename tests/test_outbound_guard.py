"""What an outbound push request may reach, for how long, and what its errors may say.
The servers here are sockets on the loopback interface; nothing leaves the machine.
"""

import http.server
import socket
import threading
import time

import pytest

from app.models.api import _validate_ntfy_server_url, _validate_push_endpoint_url
from app.notifications import outbound
from app.notifications.errors import OutboundBlockedError, OutboundTransportError
from app.notifications.retry import is_transient


@pytest.fixture(autouse=True)
def _own_session():
    outbound._thread_local.session = None
    yield
    outbound.close_all_sessions()


@pytest.fixture
def loopback_allowed(monkeypatch):
    monkeypatch.setattr(outbound, "_is_public_address", lambda ip: True)


@pytest.fixture
def server():
    """An HTTP/1.1 server that counts requests and connections."""
    seen = {"requests": [], "connections": set()}

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            seen["requests"].append(self.path)
            seen["connections"].add(self.client_address)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    seen["port"] = httpd.server_port
    yield seen
    httpd.shutdown()
    httpd.server_close()


def _dripping_server(preamble: bytes) -> int:
    """Answers with `preamble`, then one byte every 0.1 s. Returns the port."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)

    def serve():
        connection, _ = listener.accept()
        try:
            connection.recv(65536)
            connection.sendall(preamble)
            for _ in range(100):
                connection.sendall(b"a")
                time.sleep(0.1)
        except OSError:
            pass
        finally:
            connection.close()
            listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


# ---------------------------------------------------------------------------
# where it goes
# ---------------------------------------------------------------------------

AMBIGUOUS = [
    "{scheme}://127.0.0.1:8001\\@8.8.8.8",
    "{scheme}://127.0.0.1:8001\\@8.8.8.8/../api/reset?y=",
    "{scheme}://8.8.8.8/a b",
    "{scheme}://8.8.8.8/\tx",
    "{scheme}://8.8.8.8/x\r\nHost: y",
    "{scheme}://8.8.8.8/\x00",
]


@pytest.mark.parametrize("template", AMBIGUOUS)
def test_a_url_two_parsers_read_differently_is_refused(template):
    with pytest.raises(OutboundBlockedError):
        outbound.assert_safe_outbound_url(template.format(scheme="http"))
    with pytest.raises(ValueError):
        _validate_ntfy_server_url(template.format(scheme="http"))
    with pytest.raises(ValueError):
        _validate_push_endpoint_url(template.format(scheme="https"))


@pytest.mark.parametrize("url", [
    "https://ntfy.sh", "https://ntfy.example:8443/base", "https://user:pw@ntfy.example",
    "https://münchen.example", " https://ntfy.sh ",
])
def test_ordinary_server_urls_are_still_accepted(url):
    assert _validate_ntfy_server_url(url) == url.strip()


def test_the_backslash_url_does_not_reach_an_internal_service(server):
    with pytest.raises(OutboundBlockedError):
        outbound.post(f"http://127.0.0.1:{server['port']}\\@8.8.8.8", data=b"x")
    assert server["requests"] == []


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_the_connection_checks_the_address_again(server, monkeypatch, scheme):
    """https connects after a second lookup; an internal address there must not even be
    connected to."""
    monkeypatch.setattr(outbound, "assert_safe_outbound_url", lambda url, **kw: None)
    monkeypatch.setattr(outbound.socket, "getaddrinfo",
                        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))])
    connects = []
    monkeypatch.setattr(outbound.urllib3_connection, "create_connection",
                        lambda *a, **kw: connects.append(a))
    with pytest.raises(OutboundBlockedError, match="non-global"):
        outbound.post(f"{scheme}://rebind.example:{server['port']}/x", data=b"x")
    assert connects == [] and server["requests"] == []


@pytest.mark.parametrize("ip, public", [
    ("8.8.8.8", True), ("2606:4700::1111", True),
    ("127.0.0.1", False), ("::ffff:127.0.0.1", False), ("64:ff9b::7f00:1", False),
    ("2002:7f00:1::", False), ("100.64.0.1", False), ("169.254.169.254", False),
    ("fe80::1%en0", False), ("fec0::1", False), ("224.0.0.1", False), ("ff02::1", False),
])
def test_only_public_unicast_addresses_pass(ip, public):
    assert outbound._is_public_address(ip) is public


# ---------------------------------------------------------------------------
# for how long
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("preamble", [
    b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nX-Endless: ",
    b"HTTP/1.1",
], ids=["body", "header", "status line"])
def test_a_dripping_answer_ends_at_the_deadline(loopback_allowed, preamble):
    port = _dripping_server(preamble)
    started = time.monotonic()
    try:
        outbound.post(f"http://127.0.0.1:{port}/x", data=b"x", timeout=(1, 1), total_timeout=0.6)
    except OutboundTransportError:
        pass
    assert time.monotonic() - started < 3, "the server drips for ten seconds"


def test_connections_are_still_reused(loopback_allowed, server):
    for n in range(3):
        assert outbound.post(f"http://127.0.0.1:{server['port']}/{n}", data=b"x") == (200, "ok")
    assert server["requests"] == ["/0", "/1", "/2"]
    assert len(server["connections"]) == 1


def test_a_finished_request_cannot_be_cut_by_its_timer(loopback_allowed, server):
    """The socket goes back to the pool; a late timer would hit the next request on it."""
    for n in range(4):
        assert outbound.post(f"http://127.0.0.1:{server['port']}/{n}", data=b"x",
                             total_timeout=0.25)[0] == 200
        time.sleep(0.12)
    assert len(server["connections"]) == 1


# ---------------------------------------------------------------------------
# what the failure says
# ---------------------------------------------------------------------------

def test_a_failed_request_is_retryable_and_does_not_quote_its_url(loopback_allowed):
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
    with pytest.raises(OutboundTransportError) as caught:
        outbound.post(f"http://127.0.0.1:{port}/SECRETPATH?auth=tk_secret", data=b"x")
    assert is_transient(caught.value)
    assert "127.0.0.1" in str(caught.value)
    assert "SECRETPATH" not in str(caught.value) and "tk_secret" not in str(caught.value)
    # The original would follow in a traceback.
    assert caught.value.__suppress_context__


def test_an_unusable_header_is_final(loopback_allowed, server):
    with pytest.raises(OutboundBlockedError) as caught:
        outbound.post(f"http://127.0.0.1:{server['port']}/SECRETPATH", headers={"X": "a\r\nb"})
    assert "SECRETPATH" not in str(caught.value)
    assert not is_transient(caught.value)
