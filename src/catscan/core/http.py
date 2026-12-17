"""The only place in CatScan that sends network requests.

Every request passes through ``ScopePolicy`` and ``RequestBudget``. Redirects are
followed manually (max 3) and each hop is re-validated; a redirect that leaves
the scope is *not* followed and is recorded in ``HttpResult.redirect_blocked_to``.
Network problems never raise: they come back as ``HttpResult.error`` so checks
can report them as INCONCLUSIVE.

Proxy settings of the computer (``HTTP_PROXY``, the Windows proxy, ``.netrc``) are ignored on
purpose: a proxy would carry an in-scope request to another host, outside ``ScopePolicy``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from catscan import __version__
from catscan.core.scope import RequestBudget, ScopeError, ScopePolicy

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class HttpResult:
    url: str
    status_code: int | None
    headers: httpx.Headers = field(default_factory=httpx.Headers)
    body_excerpt: str = ""
    error: str | None = None  # timeout | connection_error | protocol_error | too_many_redirects
    redirect_blocked_to: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status_code is not None

    @property
    def is_html(self) -> bool:
        return "text/html" in self.headers.get("content-type", "").lower()


class ScopedClient:
    def __init__(
        self,
        policy: ScopePolicy,
        budget: RequestBudget | None = None,
        timeout: float = 5.0,
        max_redirects: int = 3,
        max_body: int = 2048,
        transport: httpx.BaseTransport | None = None,
        min_interval: float = 0.0,
    ) -> None:
        self.policy = policy
        self.min_interval = min_interval
        self._last_sent = 0.0
        self.budget = budget or RequestBudget()
        self.max_redirects = max_redirects
        self.max_body = max_body
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
            trust_env=False,  # never route a scan through a system proxy (scope, R1)
            headers={"User-Agent": f"CatScan/{__version__} (educational; local-lab-only)"},
        )

    def __enter__(self) -> ScopedClient:  # noqa: PYI034 - typing.Self needs Python 3.11+
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def get(
        self, url: str, headers: dict[str, str] | None = None, max_body: int | None = None
    ) -> HttpResult:
        """GET ``url``. Raises ScopeError / BudgetExceededError; other failures are returned."""
        return self.request("GET", url, headers, max_body)

    def pace(self) -> None:
        """Wait so that requests are at least ``min_interval`` seconds apart (rate limiting)."""
        if self.min_interval > 0:
            wait = self._last_sent + self.min_interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        self._last_sent = time.monotonic()

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        max_body: int | None = None,
    ) -> HttpResult:
        """Send a read-only request. Only GET, HEAD and OPTIONS exist: CatScan never sends
        a method that could change state on the target."""
        if method not in SAFE_METHODS:
            raise ValueError(f"method {method!r} is not allowed (read-only methods only)")
        limit = max_body or self.max_body
        current = self.policy.validate(url)
        for _ in range(self.max_redirects + 1):
            self.budget.consume()
            self.pace()
            try:
                with self._client.stream(method, current, headers=headers) as resp:
                    chunks: list[bytes] = []
                    size = 0
                    for chunk in resp.iter_bytes():
                        chunks.append(chunk)
                        size += len(chunk)
                        if size >= limit:
                            break
                    body = b"".join(chunks)[:limit].decode("utf-8", "replace")
                    # NOTE: response values get their own names; ``headers`` is the *request*
                    # header argument and must survive redirects unchanged.
                    status, resp_headers = resp.status_code, resp.headers
                    is_redirect = resp.is_redirect
            except httpx.TimeoutException:
                return HttpResult(current, None, error="timeout")
            except httpx.HTTPError:
                return HttpResult(current, None, error="connection_error")
            except Exception:  # noqa: BLE001 - e.g. h11/httpcore errors that escape httpx's own mapping
                return HttpResult(current, None, error="protocol_error")

            if is_redirect and "location" in resp_headers:
                target = urljoin(current, resp_headers["location"])
                try:
                    current = self.policy.validate(target)
                except ScopeError:
                    return HttpResult(current, status, resp_headers, body, redirect_blocked_to=target)
                continue
            return HttpResult(current, status, resp_headers, body)
        return HttpResult(current, None, error="too_many_redirects")
