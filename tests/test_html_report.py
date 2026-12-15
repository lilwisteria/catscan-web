from catscan.core.engine import ScanReport
from catscan.core.models import Finding, Severity, Status
from catscan.reporting.html_report import render_html, write_html


def finding(cid, status, severity=Severity.INFO, confidence=0.9, evidence="e", title="t"):
    return Finding(cid, title, status, severity, confidence, evidence, "why", "fix")


def make_report(findings):
    return ScanReport(
        target="http://127.0.0.1:3000", started_at="2026-12-11T10:00:00+00:00",
        finished_at="2026-12-11T10:00:01+00:00", requests_used=5, checks_run=["HDR"], findings=findings,
    )


SAMPLE = [
    finding("A-PASS", Status.PASS),
    finding("B-LOW", Status.FAIL, Severity.LOW, 0.9),
    finding("C-HIGH", Status.FAIL, Severity.HIGH, 0.5),
    finding("D-NA", Status.INCONCLUSIVE),
    finding("E-NOTAPP", Status.NOT_APPLICABLE),
]


def test_three_sections_with_counts_and_results_in_the_right_one():
    html = render_html(make_report(SAMPLE))
    failed_at = html.index("Failed (2)")
    na_at = html.index("Not evaluable (1)")
    notapp_at = html.index("Not applicable (1)")
    passed_at = html.index("Passed (1)")
    assert failed_at < na_at < notapp_at < passed_at
    assert failed_at < html.index("C-HIGH") < na_at < html.index("D-NA") < notapp_at
    assert notapp_at < html.index("E-NOTAPP") < passed_at < html.index("A-PASS")


def test_failed_findings_are_sorted_worst_first():
    html = render_html(make_report(SAMPLE))
    assert html.index("C-HIGH") < html.index("B-LOW")  # HIGH before LOW even with lower confidence


def test_target_controlled_text_cannot_inject_markup():
    evil = '<script>alert(1)</script><img src=x onerror=alert(2)>'
    html = render_html(make_report([finding("X", Status.FAIL, Severity.LOW, evidence=evil)]))
    assert evil not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_report_is_self_contained_no_scripts_no_external_resources():
    html = render_html(make_report(SAMPLE)).lower()
    assert "<script" not in html and "<link" not in html and "src=" not in html
    assert "http://" not in html.replace("http://127.0.0.1:3000", "")


def test_empty_sections_say_so():
    html = render_html(make_report([finding("A", Status.PASS)]))
    assert "Failed (0)" in html and "No weaknesses were observed" in html


def test_write_html_creates_parent_folder(tmp_path):
    out = write_html(make_report(SAMPLE), tmp_path / "nested" / "report.html")
    assert out.exists() and out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
