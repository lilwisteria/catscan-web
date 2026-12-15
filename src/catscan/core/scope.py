"""Scope enforcement and request budget (requirement R1).

Design decisions (explained in the technical report):
* Default-deny: only *loopback IP literals* are accepted. The hostname
  ``localhost`` is rejected on purpose because it is resolved through DNS / the
  hosts file and could point somewhere else.
* Only ports in ``allowed_ports`` (default: 3000, the Juice Shop port) are accepted.
* URLs with embedded credentials (``user:pass@host``) are rejected, which also
  blocks the classic ``http://127.0.0.1:3000@evil.com/`` trick.
* The request budget bounds the total number of requests per scan.
* **Explicit remote allow-list (opt-in).** A single named host can be authorised with
  ``remote_hosts`` (CLI: ``--allow-host``). It must be an exact hostname - no wildcards, no
  IPs, no ports other than 443 - and only over ``https``. Anything else stays refused, and
  every redirect hop is re-validated, so a scan cannot leave the authorised host.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


class ScopeError(Exception):
    """Raised when a URL is outside the allowed scope."""


class BudgetExceededError(Exception):
    """Raised when the request budget of a scan is used up."""


def _check_remote_host(name: str) -> None:
    """Reject anything that is not a plain, exact hostname."""
    ok = (
        bool(name)
        and name == name.lower()
        and not any(c in name for c in "*/:@ \\?#")
        and "." in name
        and not name.endswith(".")
    )
    if ok:
        try:
            ipaddress.ip_address(name)
            ok = False  # IP literals are only ever accepted as loopback
        except ValueError:
            pass
    if not ok:
        raise ValueError(f"remote host must be an exact lowercase hostname, got {name!r}")


@dataclass(frozen=True)
class ScopePolicy:
    allowed_ports: frozenset[int] = frozenset({3000})
    allowed_schemes: tuple[str, ...] = ("http", "https")
    remote_hosts: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        for name in self.remote_hosts:
            _check_remote_host(name)

    def is_remote(self, url: str) -> bool:
        """True if ``url`` points at one of the explicitly authorised remote hosts."""
        try:
            host = urlsplit(url).hostname
        except ValueError:
            return False
        return host is not None and host in self.remote_hosts

    def validate(self, url: str) -> str:
        """Return ``url`` unchanged if it is in scope, otherwise raise ``ScopeError``."""
        if not url or not isinstance(url, str):
            raise ScopeError("empty URL")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise ScopeError(f"malformed URL: {exc}") from exc

        if parts.scheme not in self.allowed_schemes:
            raise ScopeError(f"scheme not allowed: {parts.scheme or '(none)'}")
        if parts.username is not None or parts.password is not None:
            raise ScopeError("credentials in URL are not allowed")

        host = parts.hostname
        if not host:
            raise ScopeError("URL has no host")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if host in self.remote_hosts:
                if parts.scheme != "https":
                    raise ScopeError(f"authorised remote host requires https: {host}") from None
                if port not in (None, 443):
                    raise ScopeError(f"authorised remote host only allows port 443: {port}") from None
                return url
            raise ScopeError(f"host not allowed (only loopback IP literals): {host}") from None
        if not ip.is_loopback:
            raise ScopeError(f"host is not a loopback address: {host}")

        if port is None:
            port = 443 if parts.scheme == "https" else 80
        if self.allowed_ports and port not in self.allowed_ports:
            raise ScopeError(f"port not allowed: {port}")
        return url


class RequestBudget:
    """Counts requests and refuses to go past ``max_requests``."""

    def __init__(self, max_requests: int = 50) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        self.max_requests = max_requests
        self._used = 0

    @property
    def used(self) -> int:
        return self._used

    def consume(self) -> None:
        if self._used >= self.max_requests:
            raise BudgetExceededError(f"request budget exhausted ({self.max_requests})")
        self._used += 1
