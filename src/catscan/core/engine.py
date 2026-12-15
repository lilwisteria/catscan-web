"""Check discovery and scan orchestration.

* Checks are plug-ins: any ``BaseCheck`` subclass placed in ``catscan/checks/`` is
  found automatically by ``discover_checks()``.
* A crashing check never aborts the scan: it is reported as INCONCLUSIVE.
* Identical findings are de-duplicated; responses are cached per URL so several
  checks looking at ``/`` cost only one request from the budget.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from catscan.core.http import HttpResult, ScopedClient
from catscan.core.models import Finding, Severity, Status, utc_now
from catscan.core.scope import BudgetExceededError, ScopeError


@dataclass
class ScanContext:
    target: str
    client: ScopedClient
    # Passive profile: set automatically for an explicitly authorised *remote* host. Checks that
    # would request data-bearing endpoints must skip them (see checks/api.py).
    passive: bool = False
    _cache: dict[tuple[str, tuple[tuple[str, str], ...]], HttpResult] = field(default_factory=dict)

    def fetch(
        self, path: str = "/", headers: dict[str, str] | None = None, max_body: int | None = None
    ) -> HttpResult:
        """GET ``path`` relative to the target; identical (url, headers) requests are cached.

        ``max_body`` raises the read limit for this request only (used for API definitions)."""
        url = urljoin(self.target, path)
        key = (url, tuple(sorted((headers or {}).items())) + (("__max__", str(max_body)),))
        if key not in self._cache:
            self._cache[key] = self.client.get(url, headers=headers, max_body=max_body)
        return self._cache[key]

    def probe(self, method: str, path: str = "/") -> HttpResult:
        """Read-only request with another safe method (HEAD/OPTIONS); cached like ``fetch``."""
        url = urljoin(self.target, path)
        key = (url, (("__method__", method),))
        if key not in self._cache:
            self._cache[key] = self.client.request(method, url)
        return self._cache[key]


class BaseCheck:
    id: str = "BASE"
    title: str = ""

    def run(self, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError


@dataclass
class ScanReport:
    target: str
    started_at: str
    finished_at: str
    requests_used: int
    checks_run: list[str]
    findings: list[Finding]

    def summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Status}
        for f in self.findings:
            counts[f.status.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "requests_used": self.requests_used,
            "checks_run": self.checks_run,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }


def discover_checks() -> list[BaseCheck]:
    import catscan.checks as pkg

    found: list[BaseCheck] = []
    for mod_info in pkgutil.iter_modules(pkg.__path__):
        module = importlib.import_module(f"{pkg.__name__}.{mod_info.name}")
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(obj, BaseCheck)
                and obj is not BaseCheck
                and obj.__module__ == module.__name__
            ):
                found.append(obj())
    return sorted(found, key=lambda c: c.id)


def _could_not_run(check: BaseCheck, reason: str) -> Finding:
    return Finding(
        check_id=f"{check.id}-ERR",
        title=f"{check.title or check.id}: could not be evaluated",
        status=Status.INCONCLUSIVE,
        severity=Severity.INFO,
        confidence=1.0,
        evidence=reason,
        risk_rationale="The check did not complete, so nothing can be concluded about this control.",
        remediation="Re-run the scan; if it persists, inspect the target and the scan limits.",
    )


def run_scan(
    target: str, client: ScopedClient, checks: list[BaseCheck] | None = None
) -> ScanReport:
    """Run ``checks`` (default: all discovered) against ``target``.

    Raises ``ScopeError`` immediately if the target itself is out of scope.
    """
    client.policy.validate(target)
    selected = checks if checks is not None else discover_checks()
    ctx = ScanContext(target=target, client=client, passive=client.policy.is_remote(target))
    started = utc_now()

    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for check in selected:
        try:
            produced = check.run(ctx)
        except BudgetExceededError:
            produced = [_could_not_run(check, "request budget exhausted")]
        except ScopeError as exc:
            produced = [_could_not_run(check, f"blocked by scope policy: {exc}")]
        except Exception as exc:  # noqa: BLE001 - a bad check must not kill the scan
            produced = [_could_not_run(check, f"unexpected error: {type(exc).__name__}")]
        for finding in produced:
            key = finding.dedupe_key()
            if key not in seen:
                seen.add(key)
                findings.append(finding)

    return ScanReport(
        target=target,
        started_at=started,
        finished_at=utc_now(),
        requests_used=client.budget.used,
        checks_run=[c.id for c in selected],
        findings=findings,
    )
