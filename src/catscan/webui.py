"""Local web interface: ``catscan ui`` (optional extra feature, standard library only).

It is a thin front end over exactly the same code as the command line: the target goes
through the same ``ScopePolicy`` and request budget, so the page cannot be used to scan
anything the CLI would refuse.

Hardening decisions (each one is covered by a test):
* Binds to a loopback address only; a non-loopback bind address is refused at start-up.
* A random per-run **token** is required for every request (it is part of the URL that is
  printed in the terminal), so another web page cannot make the browser trigger a scan (CSRF).
* The ``Host`` header must be the loopback address and port (blocks DNS-rebinding), and a
  browser-supplied ``Origin`` header must match too.
* Request bodies are capped, only the two documented form fields are read, and everything
  echoed back is HTML-escaped.
* One scan at a time; no files are written; no JavaScript, no external resources.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import secrets
import threading
from collections.abc import Callable
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, urlsplit

from catscan import __version__
from catscan.core.engine import ScanReport, run_scan
from catscan.core.scope import ScopeError, ScopePolicy
from catscan.core.session import build_client
from catscan.reporting.html_report import render_html

MAX_BODY = 2048
DEFAULT_PORT = 8765
DEFAULT_TARGET = "http://127.0.0.1:3000"

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",  # "no-referrer" makes browsers send "Origin: null" on form posts
    "Cache-Control": "no-store",
}

PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>CatScan</title>
<style>body{{font:15px/1.5 system-ui,"Segoe UI",Arial,sans-serif;background:#f5f6f8;color:#1c2430;margin:0}}
main{{max-width:640px;margin:48px auto;padding:0 20px}}h1{{font-size:24px;margin:0}}
pre{{margin:0 0 12px;color:#55606e}}form,.box{{background:#fff;border:1px solid #d5d9e0;border-radius:8px;padding:16px 20px;margin:12px 0}}
label{{display:block;font-size:13px;color:#55606e;margin:10px 0 4px}}
input[type=text],input[type=number]{{width:100%;box-sizing:border-box;padding:8px;border:1px solid #b9c0cc;border-radius:6px;font:inherit}}
button{{margin-top:14px;padding:8px 18px;border:0;border-radius:6px;background:#1f5fa8;color:#fff;font:inherit;cursor:pointer}}
.err{{border-left:4px solid #b3261e}}.small{{font-size:13px;color:#55606e}}code{{background:#eef0f4;padding:1px 4px;border-radius:4px}}</style>
</head><body><main><pre> /\\_/\\
( o.o )  CatScan {version}
 > ^ &lt;</pre><h1>Scope-limited web security scan</h1>
{message}
<form method="post" action="/scan"><input type="hidden" name="token" value="{token}">
<label for="t">Target URL</label><input id="t" name="target" type="text" value="{target}" autocomplete="off">
<label for="m">Request budget</label><input id="m" name="max_requests" type="number" min="1" max="100" value="{budget}">
<button type="submit">Run scan</button></form>
<div class="box small">Allowed: loopback IP addresses on port(s) <code>{ports}</code>{hosts}.
Anything else is refused, exactly like the command line. Only read-only requests (GET, HEAD, OPTIONS) are sent.</div>
</main></body></html>"""

BAR = (
    '<div style="background:#1c2430;color:#fff;padding:8px 20px;font:14px system-ui,Segoe UI,Arial,sans-serif">'
    '<a style="color:#fff" href="/?token={token}">&larr; New scan</a> &nbsp;&middot;&nbsp; '
    '<a style="color:#fff" href="/report.json?token={token}">Download JSON</a></div>'
)


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


ScanFn = Callable[[str, Optional[int]], ScanReport]


class UiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], policy: ScopePolicy, scan_fn: ScanFn | None = None,
                 token: str | None = None) -> None:
        if not _is_loopback(address[0]):
            raise ValueError("the web interface only binds to a loopback address")
        super().__init__(address, _Handler)
        self.policy = policy
        self.token = token or secrets.token_urlsafe(16)
        self.scan_fn: ScanFn = scan_fn or self._default_scan
        self.last_report: ScanReport | None = None
        self.scan_lock = threading.Lock()

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def start_url(self) -> str:
        return f"{self.base_url}/?token={self.token}"

    def allowed_hosts(self) -> set[str]:
        port = self.server_address[1]
        return {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}

    def _default_scan(self, target: str, budget: int | None) -> ScanReport:
        with build_client(target, self.policy, max_requests=budget) as client:
            return run_scan(target, client)


class _Handler(BaseHTTPRequestHandler):
    server: UiServer
    server_version = "CatScanUI"
    sys_version = ""

    def log_message(self, *args: object) -> None:  # keep the terminal quiet; tokens are in URLs
        pass

    # -- helpers ----------------------------------------------------------------------------
    def _send(self, status: int, body: str | bytes, ctype: str = "text/html; charset=utf-8",
              extra: dict[str, str] | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in {**SECURITY_HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _page(self, message: str = "", target: str = DEFAULT_TARGET, budget: int = 50,
              status: int = 200) -> None:
        policy = self.server.policy
        hosts = ", plus exactly: " + ", ".join(f"<code>{escape(h)}</code>" for h in sorted(policy.remote_hosts)) \
            if policy.remote_hosts else ""
        html = PAGE.format(
            version=escape(__version__), message=message, token=escape(self.server.token),
            target=escape(target, quote=True), budget=int(budget),
            ports=", ".join(str(p) for p in sorted(policy.allowed_ports)), hosts=hosts)
        self._send(status, html)

    def _error(self, status: int, text: str) -> None:
        self._send(status, f"<!DOCTYPE html><meta charset=utf-8><title>{status}</title><p>{escape(text)}</p>")

    def _guard(self, token: str | None) -> bool:
        """Host, Origin and token checks; sends the error itself and returns False if refused."""
        if self.headers.get("Host", "") not in self.server.allowed_hosts():
            self._error(HTTPStatus.FORBIDDEN, "Forbidden: unexpected Host header")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {f"http://{h}" for h in self.server.allowed_hosts()}:
            self._error(HTTPStatus.FORBIDDEN, "Forbidden: unexpected Origin")
            return False
        if not token or not hmac.compare_digest(token.encode(), self.server.token.encode()):
            self._error(HTTPStatus.FORBIDDEN, "Forbidden: missing or wrong token (use the URL printed by catscan ui)")
            return False
        return True

    # -- routes ----------------------------------------------------------------------------------
    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        token = (parse_qs(parts.query).get("token") or [None])[0]
        if parts.path not in ("/", "/report.json"):
            self._error(HTTPStatus.NOT_FOUND, "Not found")
            return
        if not self._guard(token):
            return
        if parts.path == "/":
            self._page()
            return
        report = self.server.last_report
        if report is None:
            self._error(HTTPStatus.NOT_FOUND, "No scan has been run yet")
            return
        self._send(200, json.dumps(report.to_dict(), indent=2, ensure_ascii=False), "application/json",
                   {"Content-Disposition": 'attachment; filename="catscan-report.json"'})

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/scan":
            self._error(HTTPStatus.NOT_FOUND, "Not found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 < length <= MAX_BODY:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body missing or too large")
            return
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if not self._guard((form.get("token") or [None])[0]):
            return

        target = (form.get("target") or [""])[0].strip()
        try:
            budget = max(1, min(100, int((form.get("max_requests") or ["50"])[0])))
        except ValueError:
            budget = 50
        if not self.server.scan_lock.acquire(blocking=False):
            self._page('<div class="box err">Another scan is still running.</div>', target, budget,
                       HTTPStatus.CONFLICT)
            return
        try:
            report = self.server.scan_fn(target, budget)
        except ScopeError as exc:
            self._page(f'<div class="box err"><b>Refused: target is out of scope.</b><br>{escape(str(exc))}</div>',
                       target, budget, HTTPStatus.BAD_REQUEST)
            return
        finally:
            self.server.scan_lock.release()
        self.server.last_report = report
        html = render_html(report).replace("<body>", "<body>" + BAR.format(token=escape(self.server.token)), 1)
        self._send(200, html)


def make_server(policy: ScopePolicy, port: int = DEFAULT_PORT, scan_fn: ScanFn | None = None,
                token: str | None = None) -> UiServer:
    return UiServer(("127.0.0.1", port), policy, scan_fn, token)
