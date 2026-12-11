import httpx

from catscan.checks.cors import PROBE_ORIGIN, CorsCheck
from catscan.core.engine import run_scan
from catscan.core.models import Severity, Status
from tests.helpers import TARGET, make_client


def scan_cors(handler):
    with make_client(handler) as client:
        report = run_scan(TARGET, client, checks=[CorsCheck()])
    assert len(report.findings) == 1
    return report.findings[0]


def respond(headers):
    def handler(request):
        return httpx.Response(200, headers=headers, text="ok")

    return handler


def test_probe_sends_a_harmless_unique_origin_header():
    seen = []

    def handler(request):
        seen.append(request.headers.get("origin"))
        return httpx.Response(200, text="ok")

    scan_cors(handler)
    assert seen == [PROBE_ORIGIN]


def test_reflected_origin_with_credentials_is_high():
    f = scan_cors(respond({"access-control-allow-origin": PROBE_ORIGIN,
                           "access-control-allow-credentials": "true"}))
    assert f.status is Status.FAIL and f.severity is Severity.HIGH


def test_reflected_origin_without_credentials_is_low():
    f = scan_cors(respond({"access-control-allow-origin": PROBE_ORIGIN}))
    assert f.status is Status.FAIL and f.severity is Severity.LOW


def test_wildcard_is_low_not_high():
    f = scan_cors(respond({"access-control-allow-origin": "*"}))
    assert f.status is Status.FAIL and f.severity is Severity.LOW
    assert "*" in f.evidence


def test_wildcard_with_credentials_flag_is_flagged_as_invalid_combo():
    f = scan_cors(respond({"access-control-allow-origin": "*",
                           "access-control-allow-credentials": "true"}))
    assert f.status is Status.FAIL and "credentials" in f.title


def test_null_origin_is_medium():
    f = scan_cors(respond({"access-control-allow-origin": "null"}))
    assert f.status is Status.FAIL and f.severity is Severity.MEDIUM


def test_pinned_origin_passes():
    f = scan_cors(respond({"access-control-allow-origin": "https://app.example.test"}))
    assert f.status is Status.PASS


def test_no_cors_headers_passes():
    assert scan_cors(respond({})).status is Status.PASS


def test_timeout_is_inconclusive():
    def handler(request):
        raise httpx.ReadTimeout("slow", request=request)

    assert scan_cors(handler).status is Status.INCONCLUSIVE
