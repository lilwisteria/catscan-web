"""Exposed sensitive paths (requirement R2) with soft-404 calibration.

Method: a *fixed, small* list of well-known paths (no brute forcing) plus one
request to a random, non-existent path used as baseline.

Design decisions (explained in the technical report):
* **Soft-404 baseline** - many sites (single page apps) answer 200 for unknown
  paths. A probe whose response looks like the baseline is ignored, which avoids
  false positives.
* **Content signatures** - a path only counts as exposed if HTTP 200 *and* the
  body matches a signature of the real thing (for example ``ref: refs/`` for
  ``/.git/HEAD``). Status code alone is never enough.
* **No sensitive data stored** - evidence names the path, status and signature
  label but never quotes the response body (an exposed ``.env`` may contain secrets).
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from difflib import SequenceMatcher

from catscan.core.engine import BaseCheck, ScanContext
from catscan.core.http import HttpResult
from catscan.core.models import Finding, Severity, Status, make_finding

SIMILARITY_THRESHOLD = 0.9


@dataclass(frozen=True)
class Probe:
    suffix: str
    path: str
    title: str
    signature: re.Pattern[str]
    signature_label: str
    severity: Severity
    rationale: str
    remediation: str


def _re(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


PROBES: tuple[Probe, ...] = (
    Probe("GIT", "/.git/HEAD", "Git repository metadata exposed", _re(r"^ref: refs/"),
          "git HEAD reference", Severity.HIGH,
          "The repository history, and possibly secrets committed in it, can be downloaded.",
          "Block access to /.git and never deploy the .git directory."),
    Probe("ENV", "/.env", "Environment file exposed", _re(r"^[A-Z][A-Z0-9_]*\s*="),
          "KEY=value lines", Severity.HIGH,
          "Environment files usually contain credentials and API keys.",
          "Remove the file from the web root and rotate any credentials it held."),
    Probe("DIRLIST", "/ftp/", "Directory listing enabled", _re(r"<title>\s*(index of|listing directory)"),
          "directory listing page", Severity.MEDIUM,
          "Listings reveal file names (backups, internal documents) and make them easy to fetch.",
          "Disable directory indexing and restrict the folder."),
    Probe("METRICS", "/metrics", "Metrics endpoint exposed", _re(r"^# (HELP|TYPE) "),
          "Prometheus metrics format", Severity.LOW,
          "Operational metrics disclose internals (routes, versions, load) to anyone.",
          "Restrict /metrics to the monitoring network or require authentication."),
    Probe("APIDOCS", "/api-docs", "API documentation exposed", _re(r"swagger|openapi"),
          "Swagger/OpenAPI content", Severity.LOW,
          "API documentation maps the attack surface for an attacker.",
          "Serve API docs only in non-production or behind authentication."),
    Probe("SWAGGER", "/swagger.json", "OpenAPI definition exposed", _re(r'"(swagger|openapi)"\s*:'),
          "OpenAPI JSON", Severity.LOW,
          "The API definition maps the attack surface for an attacker.",
          "Serve API definitions only in non-production or behind authentication."),
    Probe("STATUS", "/server-status", "Server status page exposed", _re(r"apache server status"),
          "Apache server-status page", Severity.MEDIUM,
          "Shows requests, client addresses and internals.",
          "Restrict /server-status to localhost or disable mod_status."),
    Probe("PKGJSON", "/package.json", "Package manifest exposed", _re(r'"(dependencies|devDependencies)"\s*:'),
          "package.json dependencies", Severity.LOW,
          "Exact dependency versions help an attacker pick known exploits.",
          "Do not serve project manifests from the web root."),
    Probe("PHPINFO", "/phpinfo.php", "phpinfo() page exposed", _re(r"php version|phpinfo\(\)"),
          "phpinfo output", Severity.HIGH,
          "phpinfo discloses configuration, paths and environment variables.",
          "Delete the phpinfo page from production."),
)


def _mime(res: HttpResult) -> str:
    return res.headers.get("content-type", "").split(";")[0].strip().lower()


def _looks_like_baseline(res: HttpResult, base: HttpResult) -> bool:
    """True if ``res`` is just the site's generic answer for unknown paths (soft 404)."""
    if res.status_code != base.status_code or _mime(res) != _mime(base):
        return False
    return SequenceMatcher(None, res.body_excerpt, base.body_excerpt).ratio() >= SIMILARITY_THRESHOLD


class ExposureCheck(BaseCheck):
    id = "EXP"
    title = "Exposed sensitive paths"

    def run(self, ctx: ScanContext) -> list[Finding]:
        base = ctx.fetch(f"/catscan-{secrets.token_hex(4)}")
        if not base.ok:
            return [self._inconclusive(f"baseline request failed: {base.error}")]
        soft_404 = base.status_code == 200

        findings: list[Finding] = []
        errors: list[str] = []
        ignored = 0
        for probe in PROBES:
            res = ctx.fetch(probe.path)
            if not res.ok:
                errors.append(probe.path)
                continue
            if res.status_code != 200:
                continue
            if _looks_like_baseline(res, base):
                ignored += 1
                continue
            if not probe.signature.search(res.body_excerpt):
                continue
            findings.append(make_finding(
                f"EXP-{probe.suffix}", probe.title, Status.FAIL, probe.severity,
                0.7 if soft_404 else 0.9,
                f"GET {probe.path} -> HTTP 200 ({_mime(res) or 'unknown type'}); "
                f"body matches {probe.signature_label}",
                probe.rationale, probe.remediation))

        evaluated = len(PROBES) - len(errors)
        if not findings and evaluated:
            note = f"; {ignored} soft-404 look-alikes ignored" if ignored else ""
            mode = (" Server answers 200 for unknown paths, so results rely on content signatures."
                    if soft_404 else "")
            findings.append(make_finding(
                "EXP-000", self.title, Status.PASS, Severity.INFO, 0.7 if soft_404 else 0.85,
                f"None of {evaluated} well-known sensitive paths is exposed{note}",
                "No probed path returned content matching its sensitive-file signature." + mode,
                "Keep sensitive files out of the web root."))
        if errors:
            findings.append(self._inconclusive(f"{len(errors)} path(s) could not be evaluated: "
                                               + ", ".join(errors[:5])))
        return findings

    @staticmethod
    def _inconclusive(evidence: str) -> Finding:
        return make_finding(
            "EXP-ERR", "Exposed sensitive paths", Status.INCONCLUSIVE, Severity.INFO, 1.0, evidence,
            "Paths that could not be requested cannot be assessed.",
            "Make sure the target is reachable and re-run the scan.")
