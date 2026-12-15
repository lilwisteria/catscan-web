"""HTTP method exposure (requirement R2).

One ``OPTIONS /`` request. CatScan only *reads* what the server advertises; it never
sends TRACE, PUT, DELETE or any other state-changing method.

* ``TRACE``/``TRACK`` advertised   -> FAIL, MEDIUM (cross-site tracing risk)
* PUT/DELETE/PATCH advertised      -> FAIL, INFO, low confidence: an advertised method is
                                      *not* proof that it works without authorisation
* nothing risky advertised         -> PASS
* no ``Allow`` information at all  -> NOT_APPLICABLE
"""

from __future__ import annotations

from catscan.core.engine import BaseCheck, ScanContext
from catscan.core.models import Finding, Severity, Status, make_finding

RISKY = ("TRACE", "TRACK")
WRITE = ("PUT", "DELETE", "PATCH")


def advertised_methods(headers) -> set[str]:
    values = [headers.get("allow", ""), headers.get("access-control-allow-methods", "")]
    return {m.strip().upper() for v in values for m in v.split(",") if m.strip()}


class MethodsCheck(BaseCheck):
    id = "MTH"
    title = "HTTP methods"

    def run(self, ctx: ScanContext) -> list[Finding]:
        res = ctx.probe("OPTIONS", "/")
        if not res.ok:
            return [make_finding(
                "MTH-000", self.title, Status.INCONCLUSIVE, Severity.INFO, 1.0,
                f"request failed: {res.error}",
                "Without an answer the allowed methods cannot be assessed.",
                "Make sure the target is reachable and re-run the scan.")]

        methods = advertised_methods(res.headers)
        if not methods:
            return [make_finding(
                "MTH-000", self.title, Status.NOT_APPLICABLE, Severity.INFO, 0.6,
                f"OPTIONS / returned HTTP {res.status_code} without Allow information",
                "The server does not advertise its methods, so there is nothing to assess.",
                "No action needed; this is common and not a weakness by itself.")]

        out: list[Finding] = []
        risky = [m for m in RISKY if m in methods]
        write = [m for m in WRITE if m in methods]
        if risky:
            out.append(make_finding(
                "MTH-001", f"{self.title}: {', '.join(risky)} advertised", Status.FAIL,
                Severity.MEDIUM, 0.8,
                f"OPTIONS / advertises: {', '.join(sorted(methods))}",
                "TRACE can reflect request headers back and aid cross-site tracing attacks.",
                "Disable TRACE/TRACK at the web server or framework level."))
        if write:
            out.append(make_finding(
                "MTH-002", f"{self.title}: state-changing methods advertised", Status.FAIL,
                Severity.INFO, 0.4,
                f"OPTIONS / advertises {', '.join(write)} (advertised only, not tested)",
                "An advertised method does not prove it is usable without authorisation; "
                "CatScan does not send write methods, so this needs manual review.",
                "Make sure every state-changing route requires authentication and authorisation."))
        if not out:
            out.append(make_finding(
                "MTH-001", self.title, Status.PASS, Severity.INFO, 0.7,
                f"OPTIONS / advertises: {', '.join(sorted(methods))}",
                "No risky or state-changing methods are advertised on the root path.",
                "Keep the allowed method list as small as possible."))
        return out
