"""JSON report writer (requirement R5)."""

from __future__ import annotations

import json
from pathlib import Path

from catscan.core.engine import ScanReport


def to_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def write_json(report: ScanReport, path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(to_json(report), encoding="utf-8")
    return out
