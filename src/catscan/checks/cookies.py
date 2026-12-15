"""Cookie attribute analysis (requirement R2).

Design decisions (explained in the technical report):
* Cookie *values* are never stored: evidence uses ``mask()``.
* ``Secure`` can only be judged over HTTPS; on plain HTTP it is NOT_APPLICABLE.
* Cookies whose name looks like a session/auth token (name heuristic) get a higher
  severity when HttpOnly/Secure are missing. The heuristic is stated in the rationale.
* If the page sets no cookie at all, nothing can be evaluated -> NOT_APPLICABLE.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from catscan.core.engine import BaseCheck, ScanContext
from catscan.core.models import Finding, Severity, Status, make_finding, mask

_SESSION_NAME = re.compile(r"sess|sid|token|auth|jwt|login", re.IGNORECASE)


@dataclass
class Cookie:
    name: str
    value: str
    attrs: dict[str, str] = field(default_factory=dict)


def parse_set_cookie(raw: str) -> Cookie | None:
    parts = [p.strip() for p in raw.split(";")]
    name, sep, value = parts[0].partition("=")
    if not sep or not name.strip():
        return None
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        key, _, val = part.partition("=")
        if key.strip():
            attrs[key.strip().lower()] = val.strip()
    return Cookie(name.strip(), value.strip(), attrs)


class CookieCheck(BaseCheck):
    id = "CKE"
    title = "Cookie attributes"

    def run(self, ctx: ScanContext) -> list[Finding]:
        res = ctx.fetch("/")
        if not res.ok:
            return [self._inconclusive("CKE-000", f"request failed: {res.error}")]

        cookies = [c for c in map(parse_set_cookie, res.headers.get_list("set-cookie")) if c]
        if not cookies:
            return [self._inconclusive(
                "CKE-000", "GET / sets no cookies, so cookie flags cannot be evaluated")]

        https = urlsplit(res.url).scheme == "https"
        findings: list[Finding] = []
        for c in cookies:
            findings += [self._httponly(c), self._secure(c, https), self._samesite(c, https)]
        return findings

    @staticmethod
    def _inconclusive(check_id: str, evidence: str) -> Finding:
        return make_finding(
            check_id, "Cookie attributes", Status.NOT_APPLICABLE, Severity.INFO, 1.0, evidence,
            "No cookie was observed, so there is nothing to assess.",
            "Re-run after an action that sets a cookie (for example after login) if cookies matter.",
        )

    @staticmethod
    def _label(c: Cookie) -> str:
        return f"cookie '{c.name}' (value {mask(c.value)})"

    @classmethod
    def _httponly(cls, c: Cookie) -> Finding:
        sessionish = bool(_SESSION_NAME.search(c.name))
        if "httponly" in c.attrs:
            return make_finding("CKE-001", "Cookie HttpOnly flag", Status.PASS, Severity.INFO, 0.95,
                                f"{cls._label(c)}: HttpOnly present",
                                "JavaScript cannot read this cookie.", "Keep the HttpOnly flag.")
        return make_finding(
            "CKE-001", "Cookie HttpOnly flag", Status.FAIL,
            Severity.MEDIUM if sessionish else Severity.LOW, 0.9,
            f"{cls._label(c)}: HttpOnly missing",
            "Script injected into the page could read this cookie. Rated MEDIUM because the name "
            "looks like a session/auth token (name heuristic), LOW otherwise."
            if sessionish else
            "Script injected into the page could read this cookie; LOW because the name does not "
            "look like a session/auth token.",
            "Set the HttpOnly attribute on the cookie.",
        )

    @classmethod
    def _secure(cls, c: Cookie, https: bool) -> Finding:
        title = "Cookie Secure flag"
        remediation = "Serve the site over HTTPS and set the Secure attribute."
        if not https:
            return make_finding("CKE-002", title, Status.NOT_APPLICABLE, Severity.INFO, 1.0,
                                f"{cls._label(c)}: response came over plain HTTP; Secure does not apply",
                                "The Secure flag only matters for HTTPS responses.", remediation)
        if "secure" in c.attrs:
            return make_finding("CKE-002", title, Status.PASS, Severity.INFO, 0.95,
                                f"{cls._label(c)}: Secure present",
                                "The cookie is never sent over plain HTTP.", remediation)
        sessionish = bool(_SESSION_NAME.search(c.name))
        return make_finding("CKE-002", title, Status.FAIL,
                            Severity.MEDIUM if sessionish else Severity.LOW, 0.9,
                            f"{cls._label(c)}: Secure missing on HTTPS response",
                            "The cookie may be sent over unencrypted connections.", remediation)

    @classmethod
    def _samesite(cls, c: Cookie, https: bool) -> Finding:
        title = "Cookie SameSite attribute"
        remediation = "Set SameSite=Lax (or Strict); use SameSite=None only together with Secure."
        value = c.attrs.get("samesite")
        if value is None:
            return make_finding("CKE-003", title, Status.FAIL, Severity.INFO, 0.9,
                                f"{cls._label(c)}: SameSite missing",
                                "Modern browsers default to Lax, so this is only a hardening gap.",
                                remediation)
        if value.lower() == "none" and "secure" not in c.attrs:
            return make_finding("CKE-003", title, Status.FAIL, Severity.LOW, 0.9,
                                f"{cls._label(c)}: SameSite=None without Secure",
                                "Browsers reject this combination; the cookie is misconfigured.",
                                remediation)
        return make_finding("CKE-003", title, Status.PASS, Severity.INFO, 0.95,
                            f"{cls._label(c)}: SameSite={value[:10]}",
                            "Cross-site sending of the cookie is restricted.", remediation)
