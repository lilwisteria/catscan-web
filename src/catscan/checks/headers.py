"""HTTP security-header analysis (requirement R2).

Design decisions (explained in the technical report):
* A missing header is a *hardening gap*, not an exploitable vulnerability, so no
  finding from this module is rated above LOW.
* HSTS is only honoured by browsers over HTTPS. On plain HTTP it cannot be
  evaluated, so it is reported as INCONCLUSIVE instead of a false FAIL.
* Document-oriented headers (CSP, framing, referrer, permissions) matter for HTML
  documents; for other content types the confidence is lowered.
* Evidence only quotes header names/values that are not secrets.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from catscan.core.engine import BaseCheck, ScanContext
from catscan.core.http import HttpResult
from catscan.core.models import Finding, Severity, Status

HSTS_MIN_MAX_AGE = 15_552_000  # 180 days
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


def _finding(
    check_id: str,
    title: str,
    status: Status,
    severity: Severity,
    confidence: float,
    evidence: str,
    rationale: str,
    remediation: str,
) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        status=status,
        severity=severity if status is Status.FAIL else Severity.INFO,
        confidence=confidence,
        evidence=evidence,
        risk_rationale=rationale,
        remediation=remediation,
    )


def _directives(csp: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if tokens:
            result[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return result


class SecurityHeadersCheck(BaseCheck):
    id = "HDR"
    title = "HTTP security headers"

    def run(self, ctx: ScanContext) -> list[Finding]:
        res = ctx.fetch("/")
        if not res.ok:
            return [self._not_evaluable("Target did not answer", f"request failed: {res.error}")]
        assert res.status_code is not None
        if res.status_code >= 500:
            return [
                self._not_evaluable(
                    "Target returned a server error",
                    f"GET / returned HTTP {res.status_code}; headers of error pages are not representative",
                )
            ]

        doc_conf = 0.9 if res.is_html else 0.5
        return [
            self._csp(res, doc_conf),
            self._hsts(res),
            self._nosniff(res),
            self._framing(res, doc_conf),
            self._referrer(res, doc_conf),
            self._permissions(res, doc_conf),
            self._disclosure(res),
        ]

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _not_evaluable(title: str, evidence: str) -> Finding:
        return _finding(
            "HDR-000",
            title,
            Status.INCONCLUSIVE,
            Severity.INFO,
            1.0,
            evidence,
            "Without a usable response the security headers cannot be assessed.",
            "Make sure the target is running and reachable, then re-run the scan.",
        )

    @staticmethod
    def _csp(res: HttpResult, conf: float) -> Finding:
        title = "Content-Security-Policy"
        value = res.headers.get("content-security-policy")
        remediation = "Define a restrictive CSP (e.g. default-src 'self') and avoid 'unsafe-inline'/'unsafe-eval'."
        why = "CSP limits the impact of XSS; its absence alone is a hardening gap, not an exploitable flaw."
        if value is None:
            return _finding("HDR-001", title, Status.FAIL, Severity.LOW, conf,
                            "Content-Security-Policy header absent in GET / response", why, remediation)
        d = _directives(value)
        script_src = d.get("script-src", d.get("default-src", []))
        weak = [t for t in script_src if t in ("'unsafe-inline'", "'unsafe-eval'")]
        if weak:
            return _finding("HDR-001", f"{title} (weak)", Status.FAIL, Severity.LOW, conf,
                            f"CSP allows {', '.join(weak)} for scripts", why, remediation)
        return _finding("HDR-001", title, Status.PASS, Severity.INFO, conf,
                        f"Content-Security-Policy present: {value[:120]}",
                        "A CSP is set and does not allow inline/eval scripts.", remediation)

    @staticmethod
    def _hsts(res: HttpResult) -> Finding:
        title = "Strict-Transport-Security"
        remediation = f"Serve the site over HTTPS and send Strict-Transport-Security with max-age>={HSTS_MIN_MAX_AGE}."
        if urlsplit(res.url).scheme != "https":
            return _finding("HDR-002", title, Status.INCONCLUSIVE, Severity.INFO, 1.0,
                            "Target served over plain HTTP; HSTS is ignored by browsers on HTTP",
                            "HSTS can only be assessed on HTTPS responses.", remediation)
        value = res.headers.get("strict-transport-security")
        why = "Without HSTS, a first visit can be downgraded to HTTP by a network attacker."
        if value is None:
            return _finding("HDR-002", title, Status.FAIL, Severity.LOW, 0.9,
                            "Strict-Transport-Security header absent on HTTPS response", why, remediation)
        match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
        max_age = int(match.group(1)) if match else 0
        if max_age < HSTS_MIN_MAX_AGE:
            return _finding("HDR-002", f"{title} (short max-age)", Status.FAIL, Severity.LOW, 0.9,
                            f"HSTS max-age={max_age} (< {HSTS_MIN_MAX_AGE})", why, remediation)
        return _finding("HDR-002", title, Status.PASS, Severity.INFO, 0.9,
                        f"HSTS max-age={max_age}", "HSTS is configured with a long max-age.", remediation)

    @staticmethod
    def _nosniff(res: HttpResult) -> Finding:
        title = "X-Content-Type-Options"
        remediation = "Send 'X-Content-Type-Options: nosniff'."
        value = res.headers.get("x-content-type-options")
        if value is not None and value.strip().lower() == "nosniff":
            return _finding("HDR-003", title, Status.PASS, Severity.INFO, 0.95,
                            "X-Content-Type-Options: nosniff",
                            "MIME sniffing is disabled.", remediation)
        evidence = "X-Content-Type-Options header absent" if value is None else f"unexpected value: {value[:40]}"
        return _finding("HDR-003", title, Status.FAIL, Severity.LOW, 0.95, evidence,
                        "Browsers may MIME-sniff responses; a hardening gap rather than a direct flaw.",
                        remediation)

    @staticmethod
    def _framing(res: HttpResult, conf: float) -> Finding:
        title = "Clickjacking protection"
        remediation = "Send 'X-Frame-Options: DENY|SAMEORIGIN' or CSP 'frame-ancestors'."
        xfo = res.headers.get("x-frame-options", "").strip().upper()
        csp = res.headers.get("content-security-policy", "")
        if xfo in ("DENY", "SAMEORIGIN"):
            return _finding("HDR-004", title, Status.PASS, Severity.INFO, conf,
                            f"X-Frame-Options: {xfo}", "Framing by other origins is restricted.", remediation)
        if "frame-ancestors" in _directives(csp):
            return _finding("HDR-004", title, Status.PASS, Severity.INFO, conf,
                            "CSP frame-ancestors present", "Framing by other origins is restricted.", remediation)
        return _finding("HDR-004", title, Status.FAIL, Severity.LOW, conf,
                        "Neither X-Frame-Options nor CSP frame-ancestors present",
                        "The page may be embedded by other sites (clickjacking); exploitability depends on page content.",
                        remediation)

    @staticmethod
    def _referrer(res: HttpResult, conf: float) -> Finding:
        title = "Referrer-Policy"
        remediation = "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter."
        value = res.headers.get("referrer-policy")
        if value is None:
            return _finding("HDR-005", title, Status.FAIL, Severity.INFO, conf,
                            "Referrer-Policy header absent",
                            "Browsers fall back to their default policy; minor privacy hardening gap.", remediation)
        if value.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
            return _finding("HDR-005", f"{title} (permissive)", Status.FAIL, Severity.INFO, conf,
                            f"Referrer-Policy: {value[:40]}",
                            "Full URLs may leak to other origins.", remediation)
        return _finding("HDR-005", title, Status.PASS, Severity.INFO, conf,
                        f"Referrer-Policy: {value[:40]}", "A restrictive referrer policy is set.", remediation)

    @staticmethod
    def _permissions(res: HttpResult, conf: float) -> Finding:
        title = "Permissions-Policy"
        remediation = "Send a Permissions-Policy that disables unused browser features."
        if "permissions-policy" in res.headers:
            return _finding("HDR-006", title, Status.PASS, Severity.INFO, conf,
                            "Permissions-Policy present", "Browser feature access is restricted.", remediation)
        legacy = " (only the deprecated Feature-Policy header is present)" if "feature-policy" in res.headers else ""
        return _finding("HDR-006", title, Status.FAIL, Severity.INFO, conf,
                        f"Permissions-Policy header absent{legacy}",
                        "Browser features are not explicitly restricted; informational hardening gap.", remediation)

    @staticmethod
    def _disclosure(res: HttpResult) -> Finding:
        title = "Technology disclosure headers"
        remediation = "Remove X-Powered-By and hide version numbers from the Server header."
        leaks = []
        if "x-powered-by" in res.headers:
            leaks.append(f"X-Powered-By: {res.headers['x-powered-by'][:40]}")
        server = res.headers.get("server", "")
        if _VERSION_RE.search(server):
            leaks.append(f"Server: {server[:40]}")
        if leaks:
            return _finding("HDR-007", title, Status.FAIL, Severity.INFO, 0.8, "; ".join(leaks),
                            "Version details help attackers pick known exploits; informational only.", remediation)
        return _finding("HDR-007", title, Status.PASS, Severity.INFO, 0.8,
                        "No X-Powered-By header and no version number in Server header",
                        "No obvious technology/version disclosure.", remediation)
