"""Regression tests against a real local HTTP/1.1 keep-alive server.

Background: after a redirect the next request was sent with the previous *response's*
headers (a variable-shadowing bug), including its Content-Length, which made h11 raise a
LocalProtocolError on a real connection. A real socket reproduces it; keep these tests.
"""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from catscan.core.http import ScopedClient
from catscan.core.scope import RequestBudget, ScopePolicy

BIG = b"<html>" + b"x" * 30_000 + b"</html>"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive

    def do_GET(self):
        if self.path == "/redir":
            body = b"Redirecting"
            self.send_response(301)
            self.send_header("Location", "/big")
        elif self.path == "/big":
            body = BIG
            self.send_response(200)
        else:
            body = b"Not Found"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def live_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def test_redirects_and_large_bodies_on_keep_alive_connection_work(live_server):
    policy = ScopePolicy(allowed_ports=frozenset({live_server}))
    base = f"http://127.0.0.1:{live_server}"
    with ScopedClient(policy, RequestBudget(50)) as client:
        for path in ["/big", "/redir", "/small", "/big", "/redir", "/missing"]:
            res = client.get(base + path)
            assert res.error is None, (path, res.error)
        big = client.get(base + "/big")
    assert big.status_code == 200
    assert len(big.body_excerpt) == 2048  # truncated to max_body, not the full 30 KB


def test_unexpected_library_errors_become_results_not_crashes():
    class LeakyTransport(httpx.BaseTransport):
        def handle_request(self, request):
            raise RuntimeError("raw error that httpx did not wrap")

    with ScopedClient(ScopePolicy(), transport=LeakyTransport()) as client:
        res = client.get("http://127.0.0.1:3000/")
    assert res.error == "protocol_error" and res.status_code is None
