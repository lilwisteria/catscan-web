"""Compare two JSON scan reports (offline; never touches the network).

Findings are matched by ``check_id``. A change is reported as:

* ``new``                 - FAIL now, and was not FAIL before (absent, PASS or INCONCLUSIVE)
* ``resolved``            - FAIL before and an explicit PASS now, on the same target
* ``changed``             - FAIL in both scans but severity or confidence moved
* ``unchanged``           - FAIL in both scans, identical severity and confidence
* ``became_inconclusive`` - FAIL before, INCONCLUSIVE or NOT_APPLICABLE now
* ``not_comparable``      - FAIL before, but the new report cannot prove a fix: the check is
  absent from it, or it belongs to a different target

Only an explicit PASS counts as a fix. A check that disappeared or stopped being evaluable
is listed separately so it is not mistaken for one.

A report may hold several findings with the same ``check_id`` (for example one per cookie).
They are compared as one, using the worst of them, so one good cookie cannot hide a bad one.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STATUS_ORDER = {"pass": 0, "not_applicable": 1, "inconclusive": 2, "fail": 3}


class ReportFormatError(ValueError):
    """The file is not a CatScan JSON report."""


@dataclass
class ScanDiff:
    old_target: str
    new_target: str
    new: list[dict[str, Any]] = field(default_factory=list)
    resolved: list[dict[str, Any]] = field(default_factory=list)
    changed: list[dict[str, Any]] = field(default_factory=list)
    unchanged: list[dict[str, Any]] = field(default_factory=list)
    became_inconclusive: list[dict[str, Any]] = field(default_factory=list)
    not_comparable: list[dict[str, Any]] = field(default_factory=list)

    @property
    def same_target(self) -> bool:
        return self.old_target.rstrip("/") == self.new_target.rstrip("/")

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_target": self.old_target,
            "new_target": self.new_target,
            "same_target": self.same_target,
            "new": self.new,
            "resolved": self.resolved,
            "changed": self.changed,
            "unchanged": self.unchanged,
            "became_inconclusive": self.became_inconclusive,
            "not_comparable": self.not_comparable,
        }


def load_report(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ReportFormatError(f"cannot read {path}: {exc.strerror or exc}") from None
    except json.JSONDecodeError:
        raise ReportFormatError(f"{path} is not valid JSON") from None
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ReportFormatError(f"{path} is not a CatScan report (no 'findings' list)")
    for f in data["findings"]:
        if not isinstance(f, dict) or "check_id" not in f or "status" not in f:
            raise ReportFormatError(f"{path} has a malformed finding entry")
    return data


def _badness(f: dict[str, Any]) -> tuple[int, int]:
    return (STATUS_ORDER.get(f["status"], 2), SEVERITY_ORDER.get(f.get("severity", "info"), 0))


def _index(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Findings by check id; if an id is repeated, the worst finding represents it."""
    index: dict[str, dict[str, Any]] = {}
    for f in report["findings"]:
        known = index.get(f["check_id"])
        if known is None or _badness(f) > _badness(known):
            index[f["check_id"]] = f
    return index


def _brief(f: dict[str, Any]) -> dict[str, Any]:
    return {
        "check_id": f["check_id"],
        "title": f.get("title", ""),
        "status": f["status"],
        "severity": f.get("severity", "info"),
        "confidence": f.get("confidence"),
    }


def diff_reports(old: dict[str, Any], new: dict[str, Any]) -> ScanDiff:
    old_i, new_i = _index(old), _index(new)
    result = ScanDiff(str(old.get("target", "?")), str(new.get("target", "?")))

    for cid in sorted(set(old_i) | set(new_i)):
        o, n = old_i.get(cid), new_i.get(cid)
        o_fail = o is not None and o["status"] == "fail"
        n_fail = n is not None and n["status"] == "fail"

        if n_fail and not o_fail:
            result.new.append(_brief(n))
        elif o_fail and not n_fail:
            entry = _brief(o)
            entry["now"] = n["status"] if n else "absent"
            if n is None or not result.same_target:
                result.not_comparable.append(entry)
            elif n["status"] == "pass":
                result.resolved.append(entry)
            else:
                result.became_inconclusive.append(entry)
        elif o_fail and n_fail:
            same = o.get("severity") == n.get("severity") and o.get("confidence") == n.get("confidence")
            if same:
                result.unchanged.append(_brief(n))
            else:
                entry = _brief(n)
                entry["was"] = {"severity": o.get("severity"), "confidence": o.get("confidence")}
                result.changed.append(entry)

    def key(e: dict[str, Any]) -> tuple[int, str]:
        return (-SEVERITY_ORDER.get(e["severity"], 0), e["check_id"])

    for bucket in (result.new, result.resolved, result.changed, result.unchanged,
                   result.became_inconclusive, result.not_comparable):
        bucket.sort(key=key)
    return result
