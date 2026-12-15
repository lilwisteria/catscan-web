"""Builds a ``ScopedClient`` for a scan and applies the *profile* rules in one place.

Two profiles exist and are chosen by the target, never by a flag the user can forget:

* **local lab** (loopback target, the default): budget 50, no delay.
* **authorised remote host** (target host listed with ``--allow-host``): passive profile -
  smaller budget (default 40, never more than 60), at least 0.5 s between requests
  (default 1 s). Data-bearing routes are skipped by the checks (``ScanContext.passive``).
"""

from __future__ import annotations

from collections.abc import Iterable

import httpx

from catscan.core.http import ScopedClient
from catscan.core.scope import RequestBudget, ScopePolicy

LOCAL_BUDGET = 50
REMOTE_BUDGET = 40
REMOTE_BUDGET_CAP = 60
REMOTE_MIN_DELAY = 0.5
REMOTE_DEFAULT_DELAY = 1.0


def build_policy(ports: Iterable[int] | None = None, remote_hosts: Iterable[str] = ()) -> ScopePolicy:
    """Raises ``ValueError`` if a remote host is not an exact lowercase hostname."""
    return ScopePolicy(
        allowed_ports=frozenset(ports) if ports else frozenset({3000}),
        remote_hosts=frozenset(h.strip() for h in remote_hosts),
    )


def build_client(
    target: str,
    policy: ScopePolicy,
    *,
    max_requests: int | None = None,
    delay: float | None = None,
    timeout: float = 5.0,
    transport: httpx.BaseTransport | None = None,
) -> ScopedClient:
    remote = policy.is_remote(target)
    if remote:
        budget = min(max_requests or REMOTE_BUDGET, REMOTE_BUDGET_CAP)
        interval = max(REMOTE_DEFAULT_DELAY if delay is None else delay, REMOTE_MIN_DELAY)
    else:
        budget = max_requests or LOCAL_BUDGET
        interval = delay or 0.0
    return ScopedClient(
        policy, RequestBudget(budget), timeout=timeout, transport=transport, min_interval=interval
    )
