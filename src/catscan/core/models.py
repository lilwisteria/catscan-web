"""Core data models shared by every check and report (requirement R3).

Design decisions:
* Every check produces a ``Finding`` with an explicit ``Status`` so that passed,
  failed, *not evaluable* and *not applicable* checks can be reported separately (R5).
  NOT_APPLICABLE = the control does not exist for this target (informational line only);
  INCONCLUSIVE = the control applies but could not be judged (never hidden as "not applicable").
* ``severity`` is only meaningful when ``status == FAIL``; other statuses use INFO.
* Sensitive values (cookies, tokens) must never be stored raw: use ``mask()``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Status(str, Enum):
    PASS = "pass"  # control is satisfied
    FAIL = "fail"  # weakness observed
    INCONCLUSIVE = "inconclusive"  # applies, but could not be evaluated (timeout, request failed, ...)
    NOT_APPLICABLE = "not_applicable"  # does not apply to this target (no TLS on plain HTTP, no cookies, ...)


def utc_now() -> str:
    """ISO-8601 UTC timestamp, second precision."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def mask(value: str, visible: int = 4) -> str:
    """Mask a sensitive value so it can be quoted as evidence without leaking it.

    Short values are fully masked; longer ones keep only a short prefix and do
    not reveal the original length.
    """
    if not value:
        return ""
    if len(value) <= visible * 2:
        return "*" * len(value)
    return value[:visible] + "****"


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    status: Status
    severity: Severity
    confidence: float  # 0.0 - 1.0, how sure we are about this observation
    evidence: str  # short, non-sensitive summary of what was observed
    risk_rationale: str  # why it matters (or why it does not) and why this severity
    remediation: str
    timestamp: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be within 0.0-1.0, got {self.confidence}")

    def dedupe_key(self) -> tuple[str, str, str]:
        """Identity used to drop repeated findings (timestamp is intentionally ignored)."""
        return (self.check_id, self.status.value, self.evidence)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "status": self.status.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "risk_rationale": self.risk_rationale,
            "remediation": self.remediation,
            "timestamp": self.timestamp,
        }


def make_finding(
    check_id: str,
    title: str,
    status: Status,
    severity: Severity,
    confidence: float,
    evidence: str,
    rationale: str,
    remediation: str,
) -> Finding:
    """Build a Finding; severity is only kept for FAIL results, other statuses use INFO."""
    return Finding(
        check_id=check_id,
        title=title,
        status=status,
        severity=severity if status is Status.FAIL else Severity.INFO,
        confidence=confidence,
        evidence=evidence,
        risk_rationale=rationale,
        remediation=remediation,
    )
