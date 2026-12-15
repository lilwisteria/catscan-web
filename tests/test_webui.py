"""Web interface: same scope rules as the CLI, plus the web-specific protections."""

from __future__ import annotations

import threading

import httpx
import pytest

from catscan.core.engine import run_scan
from catscan.core.scope import ScopePolicy
from catscan.core.session import build_client
from catscan.webui import UiServer, make_server

TOKEN = "test-token-123"


def fake_scan_factory(policy, log):
    def handler(request):
        log.append((request.method, str(request.url)))
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html></html>")

    def scan(target, budget):
        with build_client(target, policy, max_requests=budget, transport=httpx.MockTransport(handler)) as client:
            from catscan.checks.headers import SecurityHeadersCheck
            return run_scan(target, client, checks=[SecurityHeadersCheck()])

    return scan


@pytest.fixture()
def ui():
    policy = ScopePolicy()
    log: list = []
    server = make_server(policy, port=0, scan_fn=fake_scan_factory(policy, log), token=TOKEN)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    port = server.server_address[1]
    client = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=5)
    yield server, client, log, port
    client.close()
    server.shutdown()
    server.server_close()


def post(client, target="http://127.0.0.1:3000", token=TOKEN, headers=None, budget="30"):
    return client.post("/scan", data={"token": token, "target": target, "max_requests": budget},
                       headers=headers or {})


def test_binds_to_loopback_only():
    with pytest.raises(ValueError):
        UiServer(("0.0.0.0", 0), ScopePolicy())
    with pytest.raises(ValueError):
        UiServer(("192.168.1.5", 0), ScopePolicy())


def test_form_requires_the_token(ui):
    _, client, _, _ = ui
    assert client.get("/").status_code == 403
    assert client.get("/?token=wrong").status_code == 403
    ok = client.get(f"/?token={TOKEN}")
    assert ok.status_code == 200 and "Run scan" in ok.text


def test_security_headers_are_sent(ui):
    _, client, _, _ = ui
    h = client.get(f"/?token={TOKEN}").headers
    assert "default-src 'none'" in h["content-security-policy"]
    assert h["x-frame-options"] == "DENY" and h["cache-control"] == "no-store"


def test_scan_in_scope_returns_the_report_and_json_download(ui):
    _, client, log, _ = ui
    res = post(client)
    assert res.status_code == 200 and "CatScan security configuration report" in res.text
    assert "Download JSON" in res.text and log
    dl = client.get(f"/report.json?token={TOKEN}")
    assert dl.status_code == 200 and dl.json()["target"] == "http://127.0.0.1:3000"
    assert "attachment" in dl.headers["content-disposition"]


@pytest.mark.parametrize("target", ["https://example.com/", "http://localhost:3000/", "http://192.168.1.10:3000/",
                                    "http://127.0.0.1:3000@evil.com/", "file:///etc/passwd", ""])
def test_out_of_scope_targets_are_refused_and_nothing_is_sent(ui, target):
    _, client, log, _ = ui
    res = post(client, target=target)
    assert res.status_code == 400 and "Refused" in res.text
    assert log == []


def test_wrong_token_on_post_does_not_scan(ui):
    _, client, log, _ = ui
    assert post(client, token="nope").status_code == 403
    assert log == []


def test_browser_style_same_origin_post_is_accepted(ui):
    _, client, log, port = ui
    assert post(client, headers={"Origin": f"http://127.0.0.1:{port}"}).status_code == 200
    assert log


def test_referrer_policy_lets_browsers_send_a_real_origin(ui):
    _, client, _, _ = ui
    # "no-referrer" would make browsers send "Origin: null" on form posts and break the page
    assert client.get(f"/?token={TOKEN}").headers["referrer-policy"] == "same-origin"


def test_null_origin_is_still_blocked(ui):
    _, client, log, _ = ui
    assert post(client, headers={"Origin": "null"}).status_code == 403
    assert log == []


def test_foreign_origin_is_blocked(ui):
    _, client, log, _ = ui
    assert post(client, headers={"Origin": "https://evil.example"}).status_code == 403
    assert log == []


def test_dns_rebinding_host_header_is_blocked(ui):
    _, client, log, _ = ui
    assert post(client, headers={"Host": "evil.example"}).status_code == 403
    assert client.get(f"/?token={TOKEN}", headers={"Host": "evil.example:1"}).status_code == 403
    assert log == []


def test_input_is_html_escaped(ui):
    _, client, _, _ = ui
    res = post(client, target='"><script>alert(1)</script>')
    assert "<script>alert(1)</script>" not in res.text
    assert "&lt;script&gt;" in res.text


def test_body_size_is_capped(ui):
    _, client, log, _ = ui
    res = client.post("/scan", data={"token": TOKEN, "target": "x" * 5000})
    assert res.status_code == 413 and log == []


def test_unknown_paths_and_methods(ui):
    _, client, _, _ = ui
    assert client.get("/etc/passwd").status_code == 404
    assert client.post("/other", data={"token": TOKEN}).status_code == 404
    assert client.get(f"/report.json?token={TOKEN}").status_code == 404  # nothing scanned yet


def test_default_scan_function_uses_the_same_scope_policy():
    from catscan.core.scope import ScopeError
    server = make_server(ScopePolicy(), port=0, token=TOKEN)
    try:
        with pytest.raises(ScopeError):
            server.scan_fn("https://example.com/", 10)
    finally:
        server.server_close()


def test_remote_host_is_listed_only_when_authorised():
    server = make_server(ScopePolicy(remote_hosts=frozenset({"lab.example.org"})), port=0, token=TOKEN)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        page = httpx.get(f"http://127.0.0.1:{server.server_address[1]}/?token={TOKEN}").text
        assert "lab.example.org" in page
    finally:
        server.shutdown()
        server.server_close()

