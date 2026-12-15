"""TLS check: decision logic with synthetic handshakes + the real socket path with a local server."""

from __future__ import annotations

import datetime

import pytest

from catscan.checks.tls import Handshake, TlsCheck, classify_certificate_problem, days_until
from catscan.core.engine import run_scan
from catscan.core.http import ScopedClient
from catscan.core.models import Severity, Status
from catscan.core.scope import RequestBudget, ScopeError, ScopePolicy
from tests.helpers import by_id

HTTPS_TARGET = "https://127.0.0.1:3000"


def _not_after(days: int) -> str:
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
    return when.strftime("%b %d %H:%M:%S %Y GMT")


def script(**by_key):
    """Build a fake handshake function. Keys: main, noverify, tls13, legacy."""

    def fn(host, port, *, verify, min_version=None, max_version=None, legacy_ciphers=False, **_):
        if verify:
            return by_key["main"]
        if legacy_ciphers:
            return by_key["legacy"]
        if min_version is not None:
            return by_key["tls13"]
        return by_key["noverify"]

    return fn


GOOD = Handshake(True, "TLSv1.3", "TLS_AES_256_GCM_SHA384", _not_after(200))
GOOD_NOVERIFY = Handshake(True, "TLSv1.3", "TLS_AES_256_GCM_SHA384")
REFUSED = Handshake(False, error="refused", detail="TLSV1_ALERT_PROTOCOL_VERSION")


def run(fn, target=HTTPS_TARGET, budget=50):
    policy = ScopePolicy(allowed_ports=frozenset({3000, 443}))
    with ScopedClient(policy, RequestBudget(budget)) as client:
        return run_scan(target, client, checks=[TlsCheck(handshake=fn)])


def test_plain_http_target_is_not_applicable():
    report = run(script(), target="http://127.0.0.1:3000")
    f = by_id(report.findings)["TLS-000"]
    assert f.status is Status.NOT_APPLICABLE and "plain HTTP" in f.evidence
    assert len(report.findings) == 1


def test_unreachable_https_target_is_never_not_applicable():
    """A DNS/connection failure says nothing about TLS, so it must not be hidden as 'not applicable'."""
    report = run(script(main=Handshake(False, error="connection", detail="gaierror")))
    assert by_id(report.findings)["TLS-000"].status is Status.INCONCLUSIVE


def test_modern_server_passes_everything():
    f = by_id(run(script(main=GOOD, tls13=GOOD, legacy=REFUSED, noverify=GOOD_NOVERIFY)).findings)
    assert {k: f[k].status for k in ("TLS-CERT", "TLS-VERSION", "TLS-CIPHER", "TLS-13", "TLS-LEGACY")} == {
        k: Status.PASS for k in ("TLS-CERT", "TLS-VERSION", "TLS-CIPHER", "TLS-13", "TLS-LEGACY")}


def test_self_signed_certificate_fails_but_rest_is_still_evaluated():
    bad = Handshake(False, error="certificate", detail="self-signed certificate")
    f = by_id(run(script(main=bad, noverify=GOOD_NOVERIFY, tls13=GOOD_NOVERIFY, legacy=REFUSED)).findings)
    assert f["TLS-CERT"].status is Status.FAIL and f["TLS-CERT"].severity is Severity.MEDIUM
    assert "self-signed" in f["TLS-CERT"].title
    assert f["TLS-VERSION"].status is Status.PASS  # version came from the unverified handshake


@pytest.mark.parametrize(
    "message,label,severity",
    [
        ("certificate has expired", "expired", Severity.HIGH),
        ("self-signed certificate", "self-signed", Severity.MEDIUM),
        ("Hostname mismatch, certificate is not valid for 'x'.", "host name", Severity.MEDIUM),
        ("unable to get local issuer certificate", "not trusted", Severity.MEDIUM),
        ("something odd", "could not be verified", Severity.MEDIUM),
    ],
)
def test_certificate_problem_classification(message, label, severity):
    text, sev = classify_certificate_problem(message)
    assert label in text and sev is severity


def test_certificate_expiring_soon_is_low():
    soon = Handshake(True, "TLSv1.3", "TLS_AES_256_GCM_SHA384", _not_after(5))
    f = by_id(run(script(main=soon, tls13=soon, legacy=REFUSED, noverify=soon)).findings)["TLS-CERT"]
    assert f.status is Status.FAIL and f.severity is Severity.LOW and "expires in" in f.evidence


def test_old_protocol_negotiated_is_high():
    old = Handshake(True, "TLSv1.1", "ECDHE-RSA-AES128-SHA", _not_after(200))
    f = by_id(run(script(main=old, noverify=old, tls13=REFUSED, legacy=old)).findings)
    assert f["TLS-VERSION"].status is Status.FAIL and f["TLS-VERSION"].severity is Severity.HIGH
    assert f["TLS-LEGACY"].status is Status.FAIL and f["TLS-LEGACY"].severity is Severity.HIGH


def test_missing_tls13_is_only_informational():
    tls12 = Handshake(True, "TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", _not_after(200))
    f = by_id(run(script(main=tls12, noverify=tls12, tls13=REFUSED, legacy=REFUSED)).findings)["TLS-13"]
    assert f.status is Status.FAIL and f.severity is Severity.INFO


def test_weak_cipher_is_high():
    weak = Handshake(True, "TLSv1.2", "ECDHE-RSA-DES-CBC3-SHA", _not_after(200))
    f = by_id(run(script(main=weak, noverify=weak, tls13=REFUSED, legacy=REFUSED)).findings)["TLS-CIPHER"]
    assert f.status is Status.FAIL and f.severity is Severity.HIGH


def test_client_side_limit_is_inconclusive_not_pass():
    cannot = Handshake(False, error="client_unsupported", detail="NO_PROTOCOLS_AVAILABLE")
    f = by_id(run(script(main=GOOD, noverify=GOOD_NOVERIFY, tls13=GOOD_NOVERIFY, legacy=cannot)).findings)
    assert f["TLS-LEGACY"].status is Status.INCONCLUSIVE


def test_unknown_tls_error_is_never_a_pass():
    unknown = Handshake(False, error="tls_error", detail="SOMETHING_ELSE")
    f = by_id(run(script(main=GOOD, noverify=GOOD_NOVERIFY, tls13=GOOD_NOVERIFY, legacy=unknown)).findings)
    assert f["TLS-LEGACY"].status is Status.INCONCLUSIVE


@pytest.mark.parametrize("error", ["not_tls", "connection", "client_unsupported"])
def test_unreachable_tls_is_inconclusive(error):
    dead = Handshake(False, error=error, detail="x")
    report = run(script(main=dead, noverify=dead, tls13=dead, legacy=dead))
    assert [f.check_id for f in report.findings] == ["TLS-000"]
    assert report.findings[0].status is Status.INCONCLUSIVE


def test_each_handshake_counts_against_the_budget():
    report = run(script(main=GOOD, noverify=GOOD_NOVERIFY, tls13=GOOD, legacy=REFUSED))
    assert report.requests_used == 2  # verified handshake + legacy test (TLS 1.3 already negotiated)
    tiny = run(script(main=GOOD, noverify=GOOD_NOVERIFY, tls13=GOOD, legacy=REFUSED), budget=1)
    assert any(f.check_id == "TLS-ERR" and "budget" in f.evidence for f in tiny.findings)


def test_out_of_scope_https_target_is_refused_before_any_handshake():
    calls = []

    def fn(*a, **k):
        calls.append(1)
        return GOOD

    policy = ScopePolicy()
    with ScopedClient(policy, RequestBudget()) as client, pytest.raises(ScopeError):
        run_scan("https://example.com/", client, checks=[TlsCheck(handshake=fn)])
    assert calls == []


def test_days_until_is_calendar_correct():
    assert days_until(_not_after(10)) in (9, 10)
