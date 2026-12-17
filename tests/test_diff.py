"""Diff of two JSON reports: pure data, no network."""

from __future__ import annotations

import json

import pytest

from catscan.cli import main
from catscan.reporting.diff import ReportFormatError, diff_reports, load_report


def finding(cid, status="fail", severity="low", confidence=0.8, title="t"):
    return {"check_id": cid, "status": status, "severity": severity,
            "confidence": confidence, "title": title}


def report(*findings, target="http://127.0.0.1:3000"):
    return {"target": target, "findings": list(findings)}


def ids(items):
    return [e["check_id"] for e in items]


def test_new_failure_detected():
    d = diff_reports(report(finding("A", "pass")), report(finding("A", "fail"), finding("B")))
    assert ids(d.new) == ["A", "B"]


def test_fail_to_pass_is_resolved():
    d = diff_reports(report(finding("A")), report(finding("A", "pass", "info")))
    assert ids(d.resolved) == ["A"] and not d.new


def test_fail_to_inconclusive_is_not_called_a_fix():
    d = diff_reports(report(finding("A")), report(finding("A", "inconclusive", "info")))
    assert ids(d.became_inconclusive) == ["A"] and not d.resolved


def test_fail_to_not_applicable_is_not_called_a_fix():
    d = diff_reports(report(finding("A")), report(finding("A", "not_applicable", "info")))
    assert ids(d.became_inconclusive) == ["A"] and not d.resolved


def test_check_missing_in_new_scan_is_not_called_a_fix():
    d = diff_reports(report(finding("A")), report())
    assert not d.resolved and d.not_comparable[0]["now"] == "absent"


def test_crashed_check_is_not_called_a_fix():
    d = diff_reports(report(finding("API-ERROR")), report(finding("API-ERR", "inconclusive", "info")))
    assert not d.resolved and ids(d.not_comparable) == ["API-ERROR"]


def test_pass_on_a_different_target_is_not_called_a_fix():
    d = diff_reports(report(finding("A")),
                     report(finding("A", "pass", "info"), target="http://127.0.0.1:3001"))
    assert not d.resolved and ids(d.not_comparable) == ["A"]


def test_trailing_slash_is_the_same_target():
    d = diff_reports(report(finding("A")),
                     report(finding("A", "pass", "info"), target="http://127.0.0.1:3000/"))
    assert d.same_target and ids(d.resolved) == ["A"]


@pytest.mark.parametrize("order", [("fail", "pass"), ("pass", "fail")])
def test_repeated_check_id_is_judged_by_its_worst_finding(order):
    """Two cookies share CKE-001: the good one must not hide the bad one."""
    d = diff_reports(report(finding("CKE-001")), report(*(finding("CKE-001", s) for s in order)))
    assert not d.resolved and ids(d.unchanged) == ["CKE-001"]


def test_severity_change_is_reported_with_previous_value():
    d = diff_reports(report(finding("A", severity="low")), report(finding("A", severity="high")))
    assert ids(d.changed) == ["A"] and d.changed[0]["was"]["severity"] == "low"


def test_identical_failure_is_unchanged():
    d = diff_reports(report(finding("A")), report(finding("A")))
    assert ids(d.unchanged) == ["A"] and not (d.new or d.resolved or d.changed)


def test_pass_in_both_is_ignored():
    d = diff_reports(report(finding("A", "pass")), report(finding("A", "pass")))
    assert not (d.new or d.resolved or d.changed or d.unchanged)


def test_new_failures_sorted_worst_first():
    d = diff_reports(report(), report(finding("A", severity="low"), finding("B", severity="high")))
    assert ids(d.new) == ["B", "A"]


def test_different_targets_flagged():
    d = diff_reports(report(target="http://127.0.0.1:3000"), report(target="http://127.0.0.1:3001"))
    assert not d.same_target


@pytest.mark.parametrize("content", ["not json", "[]", '{"findings": 5}', '{"findings": [{"x": 1}]}'])
def test_invalid_files_rejected(tmp_path, content):
    p = tmp_path / "r.json"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ReportFormatError):
        load_report(p)


def test_missing_file_rejected(tmp_path):
    with pytest.raises(ReportFormatError):
        load_report(tmp_path / "nope.json")


def test_bom_file_is_readable(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps(report(finding("A"))), encoding="utf-8-sig")
    assert load_report(p)["findings"][0]["check_id"] == "A"


def test_cli_diff_end_to_end(tmp_path, capsys):
    old, new, out = tmp_path / "o.json", tmp_path / "n.json", tmp_path / "d.json"
    old.write_text(json.dumps(report(finding("A"), finding("B"), finding("D"))), encoding="utf-8")
    new.write_text(json.dumps(report(finding("A", "pass", "info"), finding("B", severity="medium"),
                                     finding("C"))), encoding="utf-8")
    assert main(["diff", str(old), str(new), "--json", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert [e["check_id"] for e in data["new"]] == ["C"]
    assert [e["check_id"] for e in data["resolved"]] == ["A"]
    assert [e["check_id"] for e in data["changed"]] == ["B"]
    assert [e["check_id"] for e in data["not_comparable"]] == ["D"]
    assert "Not comparable (not a fix): 1" in capsys.readouterr().out


def test_cli_diff_bad_file_exit_code_3(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("nope", encoding="utf-8")
    assert main(["diff", str(bad), str(bad)]) == 3
