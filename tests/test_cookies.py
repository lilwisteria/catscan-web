import httpx

from catscan.checks.cookies import CookieCheck, parse_set_cookie
from catscan.core.engine import run_scan
from catscan.core.models import Severity, Status
from tests.helpers import TARGET, make_client


def scan_cookies(set_cookies, target=TARGET):
    def handler(request):
        headers = [("content-type", "text/html")] + [("set-cookie", c) for c in set_cookies]
        return httpx.Response(200, headers=headers, text="ok")

    with make_client(handler) as client:
        report = run_scan(target, client, checks=[CookieCheck()])
    return report.findings


def by_check(findings):
    return {f.check_id: f for f in findings}


def test_parser_reads_name_value_and_attributes():
    c = parse_set_cookie("sid=abc123; Path=/; HttpOnly; SameSite=Lax")
    assert (c.name, c.value) == ("sid", "abc123")
    assert "httponly" in c.attrs and c.attrs["samesite"] == "Lax"


def test_parser_rejects_garbage():
    assert parse_set_cookie("") is None
    assert parse_set_cookie("no-equals-sign; HttpOnly") is None


def test_no_cookies_is_not_applicable():
    findings = scan_cookies([])
    assert [f.status for f in findings] == [Status.NOT_APPLICABLE]


def test_session_cookie_without_httponly_is_medium_and_value_is_masked():
    secret = "SuperSecretSessionValue123456"
    f = by_check(scan_cookies([f"sessionid={secret}; Path=/"]))["CKE-001"]
    assert f.status is Status.FAIL and f.severity is Severity.MEDIUM
    assert "Supe" not in f.evidence and "(value ****)" in f.evidence


def test_ordinary_cookie_without_httponly_is_only_low():
    f = by_check(scan_cookies(["theme=dark; Path=/"]))["CKE-001"]
    assert f.status is Status.FAIL and f.severity is Severity.LOW


def test_good_cookie_over_http_passes_but_secure_is_not_applicable():
    f = by_check(scan_cookies(["sid=abcdefghijkl; HttpOnly; SameSite=Lax; Secure"]))
    assert f["CKE-001"].status is Status.PASS
    assert f["CKE-002"].status is Status.NOT_APPLICABLE  # plain HTTP target
    assert f["CKE-003"].status is Status.PASS


def test_https_cookie_without_secure_fails_and_with_secure_passes():
    bad = by_check(scan_cookies(["sid=abcdefghijkl; HttpOnly"], target="https://127.0.0.1:3000"))
    good = by_check(scan_cookies(["sid=abcdefghijkl; HttpOnly; Secure"], target="https://127.0.0.1:3000"))
    assert bad["CKE-002"].status is Status.FAIL
    assert good["CKE-002"].status is Status.PASS


def test_samesite_missing_is_info_and_none_without_secure_is_low():
    f = by_check(scan_cookies(["a=1; HttpOnly"]))["CKE-003"]
    assert f.status is Status.FAIL and f.severity is Severity.INFO
    g = by_check(scan_cookies(["a=1; HttpOnly; SameSite=None"]))["CKE-003"]
    assert g.status is Status.FAIL and g.severity is Severity.LOW


def test_several_cookies_are_all_evaluated():
    findings = scan_cookies(["a=1; HttpOnly", "b=2"])
    names_with_httponly = [f.evidence for f in findings if f.check_id == "CKE-001"]
    assert len(names_with_httponly) == 2
