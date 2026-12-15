"""Self-contained HTML report (requirement R5).

Design decisions:
* Passed / failed / not-evaluable / not-applicable results are shown in separate sections.
* Failed findings are sorted by severity, then confidence, so the most important come first.
* Jinja2 autoescaping is ON: evidence comes from the target's responses and must never be
  able to inject markup or script into the report (covered by a test).
* No JavaScript and no external resources: the file works offline and prints cleanly.
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from catscan import __version__
from catscan.core.engine import ScanReport
from catscan.core.models import Finding, Severity, Status

TEMPLATE_DIR = Path(__file__).parent / "templates"

_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def _worst_first(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-_SEVERITY_RANK[f.severity], -f.confidence, f.check_id))


def render_html(report: ScanReport) -> str:
    env = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    by_status = {s: [f for f in report.findings if f.status is s] for s in Status}
    return env.get_template("report.html").render(
        report=report,
        failed=_worst_first(by_status[Status.FAIL]),
        inconclusive=sorted(by_status[Status.INCONCLUSIVE], key=lambda f: f.check_id),
        not_applicable=sorted(by_status[Status.NOT_APPLICABLE], key=lambda f: f.check_id),
        passed=sorted(by_status[Status.PASS], key=lambda f: f.check_id),
        version=__version__,
    )


def write_html(report: ScanReport, path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(report), encoding="utf-8")
    return out
