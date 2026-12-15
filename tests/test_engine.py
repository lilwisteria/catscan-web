import httpx

from catscan.checks.headers import SecurityHeadersCheck
from catscan.core.engine import BaseCheck, discover_checks, run_scan
from catscan.core.models import Finding, Severity, Status
from catscan.core.scope import RequestBudget
from tests.helpers import GOOD_HEADERS, make_client


def _finding(evidence="e", cid="T-1"):
    return Finding(cid, "t", Status.FAIL, Severity.LOW, 0.5, evidence, "r", "fix")


class Duplicating(BaseCheck):
    id = "DUP"

    def run(self, ctx):
        return [_finding(), _finding(), _finding("different")]


class Crashing(BaseCheck):
    id = "BOOM"
    title = "crashing check"

    def run(self, ctx):
        raise RuntimeError("secret internal detail")


class Greedy(BaseCheck):
    id = "GREEDY"

    def run(self, ctx):
        ctx.fetch("/a")
        ctx.fetch("/b")
        return []


def ok_handler(request):
    return httpx.Response(200, headers=GOOD_HEADERS, text="<html></html>")


def test_discovery_finds_all_checks():
    assert [c.id for c in discover_checks()] == ["API", "CKE", "COR", "ERR", "EXP", "HDR", "MTH", "TLS"]


def test_repeated_findings_are_deduplicated():
    with make_client(ok_handler) as client:
        report = run_scan("http://127.0.0.1:3000", client, checks=[Duplicating()])
    assert len(report.findings) == 2


def test_crashing_check_is_reported_not_fatal_and_leaks_no_message():
    with make_client(ok_handler) as client:
        report = run_scan("http://127.0.0.1:3000", client, checks=[Crashing(), SecurityHeadersCheck()])
    ids = [f.check_id for f in report.findings]
    assert "BOOM-ERR" in ids and "HDR-001" in ids  # the scan carried on
    err = next(f for f in report.findings if f.check_id == "BOOM-ERR")
    assert err.status is Status.INCONCLUSIVE
    assert "RuntimeError" in err.evidence and "secret" not in err.evidence


def test_exhausted_budget_yields_inconclusive():
    with make_client(ok_handler, budget=RequestBudget(1)) as client:
        report = run_scan("http://127.0.0.1:3000", client, checks=[Greedy()])
    assert report.findings[0].status is Status.INCONCLUSIVE
    assert "budget" in report.findings[0].evidence


def test_same_url_is_fetched_only_once_per_scan():
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200, headers=GOOD_HEADERS, text="x")

    class Twice(BaseCheck):
        id = "TWICE"

        def run(self, ctx):
            ctx.fetch("/")
            ctx.fetch("/")
            return []

    with make_client(handler) as client:
        report = run_scan("http://127.0.0.1:3000", client, checks=[Twice(), SecurityHeadersCheck()])
    assert calls == ["/"] and report.requests_used == 1


def test_report_summary_and_dict_shape():
    with make_client(ok_handler) as client:
        report = run_scan("http://127.0.0.1:3000", client, checks=[SecurityHeadersCheck()])
    d = report.to_dict()
    assert d["summary"] == {"pass": 6, "fail": 0, "inconclusive": 0, "not_applicable": 1}
    assert d["target"] == "http://127.0.0.1:3000" and len(d["findings"]) == 7
