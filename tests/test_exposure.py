import httpx

from catscan.checks.exposure import PROBES, ExposureCheck
from catscan.core.engine import run_scan
from catscan.core.models import Severity, Status
from tests.helpers import TARGET, make_client

SPA_HTML = "<html><head><title>Shop</title></head><body><app-root>swagger openapi docs</app-root></body></html>"


def scan_paths(routes, *, default=None):
    """routes: {path: Response}. Unknown paths get ``default`` (404 if None)."""
    calls = []

    def handler(request):
        calls.append(request.url.path)
        if request.url.path in routes:
            return routes[request.url.path]
        return default() if default else httpx.Response(404, text="Not Found")

    with make_client(handler) as client:
        report = run_scan(TARGET, client, checks=[ExposureCheck()])
    return report, calls


def ids(report):
    return {f.check_id: f for f in report.findings}


def test_nothing_exposed_gives_a_single_pass():
    report, _ = scan_paths({})
    assert [f.check_id for f in report.findings] == ["EXP-000"]
    assert report.findings[0].status is Status.PASS


def test_exposed_git_head_is_high_and_body_is_not_quoted():
    body = "ref: refs/heads/main\n"
    report, _ = scan_paths({"/.git/HEAD": httpx.Response(200, text=body)})
    f = ids(report)["EXP-GIT"]
    assert f.status is Status.FAIL and f.severity is Severity.HIGH
    assert "refs/heads/main" not in f.evidence and "/.git/HEAD" in f.evidence
    assert "EXP-000" not in ids(report)


def test_exposed_env_file_does_not_leak_secrets_into_the_finding():
    secret = "SUPER_SECRET_KEY_9f8e7d"
    report, _ = scan_paths({"/.env": httpx.Response(200, text=f"DB_PASSWORD={secret}\nDEBUG=1\n")})
    f = ids(report)["EXP-ENV"]
    assert f.status is Status.FAIL
    assert secret not in f.evidence and secret not in f.risk_rationale


def test_directory_listing_and_metrics_are_detected():
    report, _ = scan_paths({
        "/ftp/": httpx.Response(200, text="<html><head><title>listing directory /ftp</title></head></html>"),
        "/metrics": httpx.Response(200, text="# HELP process_cpu_seconds_total x\n# TYPE x counter\n"),
    })
    found = ids(report)
    assert found["EXP-DIRLIST"].severity is Severity.MEDIUM
    assert found["EXP-METRICS"].severity is Severity.LOW


def test_200_without_signature_is_not_a_finding():
    report, _ = scan_paths({"/.env": httpx.Response(200, text="<html>friendly page</html>")})
    assert "EXP-ENV" not in ids(report)


def test_soft_404_single_page_app_causes_no_false_positives():
    # every unknown path returns the same HTML (200), and that HTML even contains "swagger"
    report, _ = scan_paths({}, default=lambda: httpx.Response(
        200, headers={"content-type": "text/html"}, text=SPA_HTML))
    assert [f.check_id for f in report.findings] == ["EXP-000"]
    f = report.findings[0]
    assert "soft-404" in f.evidence
    assert f.confidence < 0.85  # lower confidence because the server answers 200 for anything


def test_real_exposure_is_still_found_on_a_soft_404_site():
    report, _ = scan_paths(
        {"/.git/HEAD": httpx.Response(200, headers={"content-type": "text/plain"},
                                       text="ref: refs/heads/main\n")},
        default=lambda: httpx.Response(200, headers={"content-type": "text/html"}, text=SPA_HTML))
    assert ids(report)["EXP-GIT"].status is Status.FAIL


def test_baseline_failure_is_inconclusive():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    with make_client(handler) as client:
        report = run_scan(TARGET, client, checks=[ExposureCheck()])
    assert [f.status for f in report.findings] == [Status.INCONCLUSIVE]


def test_failing_probe_is_reported_but_others_are_still_evaluated():
    def handler(request):
        if request.url.path == "/metrics":
            raise httpx.ReadTimeout("slow", request=request)
        if request.url.path == "/.git/HEAD":
            return httpx.Response(200, text="ref: refs/heads/main")
        return httpx.Response(404)

    with make_client(handler) as client:
        report = run_scan(TARGET, client, checks=[ExposureCheck()])
    found = ids(report)
    assert found["EXP-GIT"].status is Status.FAIL
    assert found["EXP-ERR"].status is Status.INCONCLUSIVE and "/metrics" in found["EXP-ERR"].evidence


def test_request_count_is_bounded_and_baseline_path_is_random():
    report, calls = scan_paths({})
    assert report.requests_used == len(PROBES) + 1
    assert calls[0].startswith("/catscan-") and calls[1:] == [p.path for p in PROBES]
