import httpx

from catscan.checks.headers import SecurityHeadersCheck
from catscan.core.models import Severity, Status
from tests.helpers import GOOD_HEADERS, by_id, make_client, scan_with_headers

CHECKS = [SecurityHeadersCheck()]


def scan(headers, **kw):
    return by_id(scan_with_headers(headers, checks=CHECKS, **kw).findings)


# ---------------------------------------------------------------- positive cases
def test_hardened_response_passes_everything_assessable():
    f = scan(GOOD_HEADERS)
    for cid in ("HDR-001", "HDR-003", "HDR-004", "HDR-005", "HDR-006", "HDR-007"):
        assert f[cid].status is Status.PASS, cid
    # HSTS does not apply to a plain-HTTP target
    assert f["HDR-002"].status is Status.NOT_APPLICABLE


def test_hsts_on_https_with_long_max_age_passes():
    headers = {**GOOD_HEADERS, "strict-transport-security": "max-age=31536000; includeSubDomains"}
    f = scan(headers, target="https://127.0.0.1:3000")
    assert f["HDR-002"].status is Status.PASS


# ---------------------------------------------------------------- negative cases
def test_missing_headers_fail_but_never_above_low():
    report = scan_with_headers({"content-type": "text/html"}, checks=CHECKS)
    f = by_id(report.findings)
    for cid in ("HDR-001", "HDR-003", "HDR-004", "HDR-005", "HDR-006"):
        assert f[cid].status is Status.FAIL, cid
    # R2: a missing header on its own is not an exploitable vulnerability
    assert all(x.severity in (Severity.INFO, Severity.LOW) for x in report.findings)


def test_findings_carry_all_required_fields():
    f = scan({"content-type": "text/html"})["HDR-001"]
    assert f.evidence and f.risk_rationale and f.remediation and f.timestamp
    assert 0.0 <= f.confidence <= 1.0


def test_weak_csp_is_flagged():
    f = scan({**GOOD_HEADERS, "content-security-policy": "default-src 'self' 'unsafe-inline'"})
    assert f["HDR-001"].status is Status.FAIL
    assert "unsafe-inline" in f["HDR-001"].evidence


def test_csp_unsafe_inline_only_in_style_src_is_not_flagged():
    csp = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    assert scan({**GOOD_HEADERS, "content-security-policy": csp})["HDR-001"].status is Status.PASS


def test_hsts_missing_or_short_on_https_fails():
    f = scan(GOOD_HEADERS, target="https://127.0.0.1:3000")
    assert f["HDR-002"].status is Status.FAIL
    short = {**GOOD_HEADERS, "strict-transport-security": "max-age=60"}
    assert scan(short, target="https://127.0.0.1:3000")["HDR-002"].status is Status.FAIL


def test_wrong_nosniff_value_fails():
    assert scan({**GOOD_HEADERS, "x-content-type-options": "yes"})["HDR-003"].status is Status.FAIL


def test_framing_protection_accepts_csp_frame_ancestors_instead_of_xfo():
    headers = dict(GOOD_HEADERS)
    del headers["x-frame-options"]
    assert scan(headers)["HDR-004"].status is Status.PASS  # CSP in GOOD_HEADERS has frame-ancestors
    del headers["content-security-policy"]
    assert scan(headers)["HDR-004"].status is Status.FAIL


def test_version_disclosure_is_flagged_but_plain_server_name_is_not():
    leaky = scan({**GOOD_HEADERS, "server": "Apache/2.4.41", "x-powered-by": "Express"})
    assert leaky["HDR-007"].status is Status.FAIL
    assert "Apache/2.4.41" in leaky["HDR-007"].evidence
    assert scan({**GOOD_HEADERS, "server": "nginx"})["HDR-007"].status is Status.PASS


def test_legacy_feature_policy_is_not_treated_as_permissions_policy():
    headers = dict(GOOD_HEADERS)
    del headers["permissions-policy"]
    f = scan({**headers, "feature-policy": "payment 'self'"})["HDR-006"]
    assert f.status is Status.FAIL and "Feature-Policy" in f.evidence


def test_non_html_response_lowers_confidence_of_document_headers():
    f = scan({"content-type": "application/json"})
    assert f["HDR-001"].confidence < 0.9


# ------------------------------------------------- error handling / not evaluable
def test_timeout_is_inconclusive_not_a_failure():
    def handler(request):
        raise httpx.ReadTimeout("slow", request=request)

    from catscan.core.engine import run_scan

    with make_client(handler) as client:
        report = run_scan("http://127.0.0.1:3000", client, checks=CHECKS)
    assert [x.check_id for x in report.findings] == ["HDR-000"]
    assert report.findings[0].status is Status.INCONCLUSIVE
    assert "timeout" in report.findings[0].evidence


def test_server_error_response_is_inconclusive():
    report = scan_with_headers({"content-type": "text/html"}, status=503, checks=CHECKS)
    assert [x.status for x in report.findings] == [Status.INCONCLUSIVE]
