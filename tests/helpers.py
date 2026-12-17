"""Shared helpers: synthetic HTTP responses via httpx.MockTransport (no real network)."""

from __future__ import annotations

from collections.abc import Callable

import httpx

from catscan.core.engine import BaseCheck, ScanReport, run_scan
from catscan.core.http import ScopedClient
from catscan.core.models import Finding
from catscan.core.scope import RequestBudget, ScopePolicy

TARGET = "http://127.0.0.1:3000"

GOOD_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=()",
    "server": "nginx",
}


def make_client(handler: Callable[[httpx.Request], httpx.Response], **kwargs) -> ScopedClient:
    budget = kwargs.pop("budget", None) or RequestBudget()
    return ScopedClient(ScopePolicy(), budget, transport=httpx.MockTransport(handler), **kwargs)


def scan_with_headers(
    headers: dict[str, str],
    *,
    status: int = 200,
    target: str = TARGET,
    checks: list[BaseCheck] | None = None,
) -> ScanReport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, headers=headers, text="<html></html>")

    with make_client(handler) as client:
        return run_scan(target, client, checks=checks)


def by_id(findings: list[Finding]) -> dict[str, Finding]:
    return {f.check_id: f for f in findings}
