"""CLI wiring for scan flags, ``analyze`` and ``ui`` (no real network)."""

from __future__ import annotations

import json

import httpx

from catscan import cli
from catscan.analysis import ai_assist

REPORT = {"target": "http://127.0.0.1:3000", "findings": [
    {"check_id": "HDR-001", "title": "CSP", "status": "fail", "severity": "low", "confidence": 0.9,
     "evidence": "e", "remediation": "r"}]}


def write_report(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(REPORT), encoding="utf-8")
    return path


def test_analyze_without_send_writes_a_prompt_and_sends_nothing(tmp_path, monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("network used")
    monkeypatch.setattr(ai_assist, "request_analysis", forbidden)
    path = write_report(tmp_path)
    assert cli.main(["analyze", str(path)]) == 0
    out = tmp_path / "scan.ai-prompt.md"
    assert out.exists() and "Findings:" in out.read_text(encoding="utf-8")


def test_analyze_send_needs_a_key(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert cli.main(["analyze", str(write_report(tmp_path)), "--send"]) == 3
    assert not (tmp_path / "scan.ai-analysis.md").exists()


def test_analyze_send_writes_labelled_markdown(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    seen = {}

    def fake(prompt, key, model, **kw):
        seen.update(key=key, model=model)
        return "Fix CSP first."
    monkeypatch.setattr(ai_assist, "request_analysis", fake)
    assert cli.main(["analyze", str(write_report(tmp_path)), "--send", "--lang", "tr"]) == 0
    text = (tmp_path / "scan.ai-analysis.md").read_text(encoding="utf-8")
    assert "AI-generated" in text and "Fix CSP first." in text and "sk-test" not in text
    assert seen["key"] == "sk-test"


def test_analyze_rejects_a_file_that_is_not_a_report(tmp_path):
    bad = tmp_path / "x.json"
    bad.write_text("[1,2]", encoding="utf-8")
    assert cli.main(["analyze", str(bad)]) == 3
    assert cli.main(["analyze", str(tmp_path / "missing.json")]) == 3


def test_scan_rejects_an_invalid_allow_host():
    assert cli.main(["scan", "https://x.org", "--allow-host", "*.org"]) == 2


def test_remote_target_without_allow_host_is_refused(monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("network used")
    monkeypatch.setattr(httpx.Client, "send", forbidden)
    assert cli.main(["scan", "https://challenge.phantom-lab.org"]) == 2


def test_ui_refuses_a_busy_or_invalid_setup(monkeypatch):
    assert cli.main(["ui", "--allow-host", "*.org"]) == 3


def test_summary_line_counts_not_applicable():
    from rich.console import Console

    from catscan.cli import print_report
    from catscan.core.engine import ScanReport
    from catscan.core.models import Finding, Severity, Status

    report = ScanReport("http://127.0.0.1:3000", "s", "f", 1, ["TLS"], [
        Finding("TLS-000", "TLS", Status.NOT_APPLICABLE, Severity.INFO, 1.0, "plain HTTP", "w", "r")])
    console = Console(record=True, width=200)
    print_report(report, console)
    assert "not applicable: 1" in console.export_text()
