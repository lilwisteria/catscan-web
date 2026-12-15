"""CORS policy analysis (requirement R2).

Method: one request carrying a harmless, unique ``Origin`` header
(``https://catscan-probe.invalid``) and a look at how the server answers.

Design decisions (explained in the technical report):
* The severity depends on the *combination* of headers, not on a single header:
  - reflected origin + ``Allow-Credentials: true``  -> HIGH (authenticated cross-origin reads)
  - reflected origin without credentials            -> LOW
  - wildcard ``*``                                  -> LOW (browsers never send credentials to ``*``)
  - ``null`` origin allowed                         -> MEDIUM (sandboxed iframes can send it)
* A pinned, specific origin is a PASS; no CORS headers at all is a PASS (same-origin only).
"""

from __future__ import annotations

from catscan.core.engine import BaseCheck, ScanContext
from catscan.core.http import HttpResult
from catscan.core.models import Finding, Severity, Status, make_finding

PROBE_ORIGIN = "https://catscan-probe.invalid"
_REMEDIATION = "Allow only an explicit allow-list of trusted origins; never reflect the Origin header blindly."


def evaluate_cors(res: HttpResult, prefix: str, title: str) -> list[Finding]:
    """Assess the CORS answer ``res`` (a response to a request carrying ``PROBE_ORIGIN``).

    Shared by the root check (``COR``) and the API check (``API-CORS``)."""
    if not res.ok:
        return [
            make_finding(
                f"{prefix}-000", title, Status.INCONCLUSIVE, Severity.INFO, 1.0,
                f"request failed: {res.error}",
                "Without an answer the CORS policy cannot be assessed.",
                "Make sure the target is reachable and re-run the scan.",
            )
        ]

    cid = f"{prefix}-001"
    acao = res.headers.get("access-control-allow-origin")
    creds = res.headers.get("access-control-allow-credentials", "").strip().lower() == "true"

    if acao is None:
        return [make_finding(
            cid, title, Status.PASS, Severity.INFO, 0.8,
            "No Access-Control-Allow-Origin header: cross-origin reads are not allowed",
            "Browsers enforce the same-origin policy for this resource.", _REMEDIATION)]

    acao = acao.strip()
    if acao == PROBE_ORIGIN:
        if creds:
            return [make_finding(
                cid, f"{title}: reflected origin with credentials", Status.FAIL,
                Severity.HIGH, 0.9,
                "Server echoed an arbitrary Origin and sent Access-Control-Allow-Credentials: true",
                "Any website could read authenticated responses on behalf of a logged-in user.",
                _REMEDIATION)]
        return [make_finding(
            cid, f"{title}: reflected origin", Status.FAIL, Severity.LOW, 0.9,
            "Server echoed an arbitrary Origin (no credentials allowed)",
            "Any website can read this response in a browser; impact is limited to data "
            "that needs no authentication, hence LOW.", _REMEDIATION)]
    if acao == "*":
        if creds:
            return [make_finding(
                cid, f"{title}: wildcard with credentials flag", Status.FAIL,
                Severity.LOW, 0.9,
                "Access-Control-Allow-Origin: * together with Allow-Credentials: true",
                "Invalid combination that browsers reject; shows a misconfigured policy but is "
                "not directly exploitable.", _REMEDIATION)]
        return [make_finding(
            cid, f"{title}: wildcard origin", Status.FAIL, Severity.LOW, 0.8,
            "Access-Control-Allow-Origin: *",
            "Any website can read this response in a browser. Browsers send no cookies to a "
            "wildcard policy, so only unauthenticated data is exposed; fine for public "
            "resources, questionable for APIs.", _REMEDIATION)]
    if acao.lower() == "null":
        return [make_finding(
            cid, f"{title}: null origin allowed", Status.FAIL, Severity.MEDIUM, 0.85,
            "Access-Control-Allow-Origin: null",
            "The 'null' origin can be produced by sandboxed iframes and local files, so it "
            "is effectively open to attackers.", _REMEDIATION)]
    return [make_finding(
        cid, title, Status.PASS, Severity.INFO, 0.85,
        f"Access-Control-Allow-Origin is pinned to a specific origin ({acao[:60]})",
        "The probe origin was not echoed, so the allow-list is not blindly reflected.",
        _REMEDIATION)]


class CorsCheck(BaseCheck):
    id = "COR"
    title = "CORS policy"

    def run(self, ctx: ScanContext) -> list[Finding]:
        return evaluate_cors(ctx.fetch("/", headers={"Origin": PROBE_ORIGIN}), "COR", self.title)
