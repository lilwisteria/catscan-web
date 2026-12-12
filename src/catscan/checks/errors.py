"""Error-page information leak (requirement R2).

One request to a malformed, harmless path (``/%``) to provoke an error page, then a look
for stack-trace / server-path patterns. The response body is **never quoted**: evidence
names only the pattern types found.

* error response containing trace patterns -> FAIL, MEDIUM
* error response without such patterns     -> PASS
* the server answered 2xx/3xx (no error produced) or the request failed -> INCONCLUSIVE
"""

from __future__ import annotations

import re

from catscan.core.engine import BaseCheck, ScanContext
from catscan.core.models import Finding, Severity, Status, make_finding

PROBE_PATH = "/%"

PATTERNS: dict[str, re.Pattern[str]] = {
    "javascript stack frame": re.compile(r"\n\s+at\s+\S+.*\(.*:\d+:\d+\)|\bat\s+\S+\s+\(.*:\d+:\d+\)"),
    "node_modules path": re.compile(r"node_modules[\\/]"),
    "python traceback": re.compile(r"Traceback \(most recent call last\)"),
    "java stack frame": re.compile(r"\bat\s+[\w.$]+\([\w$]+\.java:\d+\)"),
    "absolute file path": re.compile(r"(?:[A-Za-z]:\\|/(?:home|usr|var|app|opt)/)[\w.\\/-]{3,}"),
}


def find_leaks(text: str) -> list[str]:
    return [name for name, rx in PATTERNS.items() if rx.search(text)]


class ErrorPageCheck(BaseCheck):
    id = "ERR"
    title = "Error page information leak"

    def run(self, ctx: ScanContext) -> list[Finding]:
        res = ctx.fetch(PROBE_PATH)
        if not res.ok:
            return [make_finding(
                "ERR-000", self.title, Status.INCONCLUSIVE, Severity.INFO, 1.0,
                f"request failed: {res.error}",
                "Without an answer the error handling cannot be assessed.",
                "Make sure the target is reachable and re-run the scan.")]
        if res.status_code < 400:
            return [make_finding(
                "ERR-000", self.title, Status.INCONCLUSIVE, Severity.INFO, 0.7,
                f"malformed path returned HTTP {res.status_code}, so no error page was produced",
                "Without an error response there is nothing to inspect.",
                "No action needed.")]

        leaks = find_leaks(res.body_excerpt)
        if leaks:
            return [make_finding(
                "ERR-001", f"{self.title}: stack trace or path", Status.FAIL, Severity.MEDIUM, 0.85,
                f"HTTP {res.status_code} error page contains: {', '.join(leaks)} (content not stored)",
                "Internal file paths and code frames help an attacker map the application.",
                "Return a generic error page in production and log details server-side only.")]
        return [make_finding(
            "ERR-001", self.title, Status.PASS, Severity.INFO, 0.7,
            f"HTTP {res.status_code} error page contains no stack-trace or path patterns",
            "The error response does not expose internal details.",
            "Keep detailed errors out of production responses.")]
