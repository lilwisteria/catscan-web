"""API security configuration (requirement R2, optional "API security testing").

CatScan only *reads*: GET requests, never a state-changing method, never request bodies, and
never a login attempt. The checks look at how the API is configured, not at what it contains.

Steps and findings
* Discovery - a few well-known API roots. If nothing answers like an API, one NOT_APPLICABLE
  finding (``API-000``) is reported and the rest is skipped.
* ``API-AUTH-*``  *unauthenticated access*: a short, fixed list of sensitive-looking routes
  (users, admin configuration, ...). 401/403 = protected; 200 with a JSON body = FAIL.
  A catch-all baseline (a random unknown API route) removes false positives from servers that
  answer 200 to everything.
* ``API-FIELDS``  response bodies are scanned for *field names* that look sensitive
  (password, token, hash, ...). Only the names are reported, never values.
* ``API-CTYPE``   JSON served with a non-JSON content type (browser sniffing / XSS risk).
* ``API-ERROR``   unknown API routes must not leak stack traces or file paths.
* ``API-CORS``    the same CORS assessment as for ``/``, applied to an API route.
* ``API-RATE``    rate-limit signals. Their absence is INCONCLUSIVE, not FAIL: proving a missing
  limit would need a request flood, which CatScan never sends.
* ``API-SPEC``    when an OpenAPI/Swagger file is exposed, it is read for authentication coverage.

Passive profile (explicitly authorised remote host, see ``ScanContext.passive``): routes that
could return data (``API-AUTH``, ``API-FIELDS``) are **not requested**; they are reported as
INCONCLUSIVE with that reason. Everything else only touches discovery, 404 and documentation paths.

Response bodies are never stored: evidence holds status codes, content types and counts.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from catscan.checks.cors import PROBE_ORIGIN, evaluate_cors
from catscan.checks.errors import find_leaks
from catscan.core.engine import BaseCheck, ScanContext
from catscan.core.http import HttpResult
from catscan.core.models import Finding, Severity, Status, make_finding

DISCOVERY_PATHS = ("/api", "/rest", "/api/v1", "/api/Products", "/rest/products/search?q=", "/graphql")
BASELINE_PATHS = ("/api/catscan-probe-404", "/rest/catscan-probe-404")
SPEC_PATHS = ("/swagger.json", "/openapi.json", "/v3/api-docs", "/api-docs/swagger.json")
SPEC_MAX_BODY = 65536
RATE_LIMIT_HEADERS = ("ratelimit-limit", "ratelimit-remaining", "ratelimit", "x-ratelimit-limit",
                      "x-ratelimit-remaining", "x-rate-limit-limit", "retry-after")

SENSITIVE_FIELD = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|hash|ssn|credit[_-]?card|cvv|iban)",
    re.IGNORECASE,
)
JSON_KEY = re.compile(r'"([A-Za-z0-9_\-]{1,40})"\s*:')


@dataclass(frozen=True)
class SensitiveRoute:
    suffix: str
    path: str
    label: str
    severity: Severity


SENSITIVE_ROUTES: tuple[SensitiveRoute, ...] = (
    SensitiveRoute("USERS", "/api/Users", "user accounts", Severity.HIGH),
    SensitiveRoute("USERS2", "/api/users", "user accounts", Severity.HIGH),
    SensitiveRoute("ADMIN", "/api/admin", "administration", Severity.HIGH),
    SensitiveRoute("CONFIG", "/rest/admin/application-configuration", "application configuration",
                   Severity.MEDIUM),
    SensitiveRoute("BASKET", "/rest/basket/1", "per-user object addressed by a guessable id",
                   Severity.MEDIUM),
    SensitiveRoute("VERSION", "/rest/admin/application-version", "application version", Severity.LOW),
)


def looks_like_json(res: HttpResult) -> bool:
    """A 200 answer that declares JSON or whose body starts like JSON. An HTML page (the usual
    single-page-app fallback) starts with ``<`` and therefore never counts."""
    if not res.ok or res.status_code != 200:
        return False
    ctype = res.headers.get("content-type", "").lower()
    return "json" in ctype or res.body_excerpt.lstrip()[:1] in ("{", "[")


def sensitive_field_names(body: str) -> list[str]:
    """Names (not values) of JSON keys that look sensitive. Works on truncated bodies."""
    names = {k for k in JSON_KEY.findall(body) if SENSITIVE_FIELD.search(k)}
    return sorted(names)


def _spec_from(res: HttpResult) -> dict | None:
    if not looks_like_json(res):
        return None
    try:
        data = json.loads(res.body_excerpt)
    except ValueError:
        return None
    if isinstance(data, dict) and isinstance(data.get("paths"), dict):
        return data
    return None


def assess_spec(spec: dict) -> tuple[int, list[str], bool]:
    """-> (operation count, state-changing operations without a security requirement, has schemes)."""
    schemes = bool(
        spec.get("securityDefinitions") or (spec.get("components") or {}).get("securitySchemes")
    )
    global_security = bool(spec.get("security"))
    total, open_writes = 0, []
    for path, item in spec["paths"].items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(op, dict):
                continue
            total += 1
            protected = global_security or bool(op.get("security"))
            if method.lower() != "get" and not protected:
                open_writes.append(f"{method.upper()} {path}")
    return total, open_writes, schemes


class ApiCheck(BaseCheck):
    id = "API"
    title = "API security"

    def run(self, ctx: ScanContext) -> list[Finding]:
        discovered = [(p, ctx.fetch(p)) for p in DISCOVERY_PATHS]
        spec_path, spec = None, None
        for path in SPEC_PATHS:
            spec = _spec_from(ctx.fetch(path, max_body=SPEC_MAX_BODY))
            if spec is not None:
                spec_path = path
                break
        found = [(p, r) for p, r in discovered
                 if looks_like_json(r) or (r.ok and r.status_code in (401, 403))]
        if not found and spec is None:
            return [make_finding(
                "API-000", self.title, Status.NOT_APPLICABLE, Severity.INFO, 0.7,
                "no API root answered like an API (JSON or 401/403) on the probed paths",
                "Without a detected API surface the API checks have nothing to evaluate.",
                "Run the scan again with a target that exposes an API, or add its root path.")]

        baselines = [(p, ctx.fetch(p)) for p in BASELINE_PATHS]
        findings: list[Finding] = []
        auth_findings, auth_bodies = self._auth(ctx, baselines)
        findings += auth_findings
        findings += self._errors(baselines)
        json_responses = [r for _, r in found if looks_like_json(r)]
        findings += self._fields(ctx, json_responses, auth_bodies)
        findings += self._content_type(json_responses)
        findings += self._cors(ctx, found)
        findings += self._rate(found + baselines)
        if spec is not None and spec_path is not None:
            findings += self._spec(spec_path, spec)
        return findings

    # -- unauthenticated access ----------------------------------------------------------
    def _auth(
        self, ctx: ScanContext, baselines: list[tuple[str, HttpResult]]
    ) -> tuple[list[Finding], list[str]]:
        """-> (findings, anonymous JSON bodies seen; the bodies are only inspected, never stored)."""
        title = f"{self.title}: unauthenticated access"
        if ctx.passive:
            return [make_finding(
                "API-AUTH-000", title, Status.INCONCLUSIVE, Severity.INFO, 1.0,
                "skipped: remote host is scanned with the passive profile, data routes are not requested",
                "Requesting user or admin routes on a remote system could return real data, "
                "which this tool must not collect.",
                "Run the local-lab profile against a copy of the application to evaluate this control.")], []
        if any(looks_like_json(r) for _, r in baselines):
            return [make_finding(
                "API-AUTH-000", title, Status.INCONCLUSIVE, Severity.INFO, 0.7,
                "unknown API routes answer 200 with JSON, so a 200 cannot prove a route exists",
                "A catch-all JSON answer would make every route look exposed (false positives).",
                "Review the sensitive routes manually.")], []

        findings: list[Finding] = []
        bodies: list[str] = []
        protected = 0
        for route in SENSITIVE_ROUTES:
            res = ctx.fetch(route.path)
            if not res.ok:
                continue
            if res.status_code in (401, 403):
                protected += 1
            elif looks_like_json(res):
                bodies.append(res.body_excerpt)
                findings.append(make_finding(
                    f"API-AUTH-{route.suffix}", f"{title}: {route.path}", Status.FAIL, route.severity, 0.8,
                    f"GET {route.path} returned HTTP 200 with a JSON body and no credentials were sent "
                    f"({route.label}; body not stored)",
                    f"The route looks like it serves {route.label} but answered without authentication. "
                    "Whether the data itself is sensitive was not inspected.",
                    "Require authentication and authorisation on this route."))
        if not findings:
            if protected:
                findings.append(make_finding(
                    "API-AUTH", title, Status.PASS, Severity.INFO, 0.7,
                    f"{protected} sensitive-looking route(s) answered 401/403 without credentials",
                    "The probed routes refuse anonymous requests.",
                    "Keep authentication enforced on every non-public route."))
            else:
                findings.append(make_finding(
                    "API-AUTH-000", title, Status.NOT_APPLICABLE, Severity.INFO, 0.6,
                    f"none of the {len(SENSITIVE_ROUTES)} probed routes exists on this target",
                    "Nothing to evaluate: the fixed route list did not match this application.",
                    "Test the application's own sensitive routes manually."))
        return findings, bodies

    # -- sensitive field names -----------------------------------------------------------
    def _fields(
        self, ctx: ScanContext, json_responses: list[HttpResult], auth_bodies: list[str]
    ) -> list[Finding]:
        title = f"{self.title}: sensitive field names"
        if ctx.passive:
            return [make_finding(
                "API-FIELDS", title, Status.INCONCLUSIVE, Severity.INFO, 1.0,
                "skipped: passive profile does not read data routes",
                "Field names are only inspected on the local lab target.",
                "Run the local-lab profile against a copy of the application.")]
        bodies = auth_bodies + [r.body_excerpt for r in json_responses]
        names = sorted({n for b in bodies for n in sensitive_field_names(b)})
        if names:
            return [make_finding(
                "API-FIELDS", f"{title} in anonymous responses", Status.FAIL, Severity.HIGH, 0.6,
                f"anonymous JSON responses contain field names: {', '.join(names[:8])} (values not stored)",
                "Fields with these names often hold credentials or personal data. A name alone does "
                "not prove the value is sensitive, hence the moderate confidence.",
                "Remove such fields from anonymous responses or return them only to authorised users.")]
        if bodies:
            return [make_finding(
                "API-FIELDS", title, Status.PASS, Severity.INFO, 0.5,
                "no sensitive-looking field names in the inspected anonymous JSON responses",
                "Only the first part of each response is inspected, so this is not exhaustive.",
                "Review response schemas for fields that should never leave the server.")]
        return [make_finding(
            "API-FIELDS", title, Status.NOT_APPLICABLE, Severity.INFO, 0.6,
            "no anonymous JSON response was available to inspect",
            "Without a response body there is nothing to inspect.", "No action needed.")]

    # -- content type ------------------------------------------------------------------------
    def _content_type(self, json_responses: list[HttpResult]) -> list[Finding]:
        title = f"{self.title}: JSON content type"
        if not json_responses:
            return []
        wrong = [r for r in json_responses if "json" not in r.headers.get("content-type", "").lower()]
        if wrong:
            return [make_finding(
                "API-CTYPE", f"{title} missing", Status.FAIL, Severity.LOW, 0.8,
                f"{len(wrong)} JSON response(s) were served with content type "
                f"'{wrong[0].headers.get('content-type', '(none)')[:40]}'",
                "A browser may sniff or render such a body as HTML; it also breaks API clients.",
                "Send Content-Type: application/json and X-Content-Type-Options: nosniff.")]
        return [make_finding(
            "API-CTYPE", title, Status.PASS, Severity.INFO, 0.85,
            f"{len(json_responses)} JSON response(s) declare a JSON content type",
            "Responses are labelled correctly, so browsers do not guess.", "Keep it that way.")]

    # -- verbose errors ------------------------------------------------------------------
    def _errors(self, baselines: list[tuple[str, HttpResult]]) -> list[Finding]:
        title = f"{self.title}: error responses"
        errors = [(p, r) for p, r in baselines if r.ok and r.status_code >= 400]
        if not errors:
            return [make_finding(
                "API-ERROR", title, Status.INCONCLUSIVE, Severity.INFO, 0.6,
                "unknown API routes did not return an error status, so there is no error body to inspect",
                "Without an error response nothing can be assessed.", "No action needed.")]
        leaky = [(p, find_leaks(r.body_excerpt)) for p, r in errors]
        leaky = [(p, names) for p, names in leaky if names]
        if leaky:
            _, names = leaky[0]
            return [make_finding(
                "API-ERROR", f"{title}: stack trace or path", Status.FAIL, Severity.MEDIUM, 0.85,
                f"error response for an unknown route contains: {', '.join(names)} (content not stored)",
                "Internal paths and code frames help an attacker map the API.",
                "Return a generic JSON error in production and log details server-side only.")]
        return [make_finding(
            "API-ERROR", title, Status.PASS, Severity.INFO, 0.7,
            f"{len(errors)} error response(s) for unknown API routes contain no stack-trace or path patterns",
            "Error answers do not expose internal details.", "Keep detailed errors out of responses.")]

    # -- CORS --------------------------------------------------------------------------------
    def _cors(self, ctx: ScanContext, found: list[tuple[str, HttpResult]]) -> list[Finding]:
        target = next((p for p, r in found if looks_like_json(r)), found[0][0] if found else None)
        if target is None:
            return []
        res = ctx.fetch(target, headers={"Origin": PROBE_ORIGIN})
        return evaluate_cors(res, "API-CORS", f"{self.title}: CORS")

    # -- rate limiting ---------------------------------------------------------------------------
    def _rate(self, responses: list[tuple[str, HttpResult]]) -> list[Finding]:
        title = f"{self.title}: rate limiting"
        present = sorted({h for _, r in responses if r.ok for h in RATE_LIMIT_HEADERS if h in r.headers})
        if present:
            return [make_finding(
                "API-RATE", title, Status.PASS, Severity.INFO, 0.6,
                f"rate-limit signals present: {', '.join(present)}",
                "The API advertises that it limits request rates.",
                "Make sure the limits are also enforced for login and other sensitive routes.")]
        return [make_finding(
            "API-RATE", title, Status.INCONCLUSIVE, Severity.INFO, 0.5,
            "no rate-limit headers seen; enforcement itself cannot be tested without sending bursts of requests",
            "Many servers limit requests without advertising it, and CatScan deliberately never floods a target.",
            "Verify rate limiting manually, especially on authentication routes.")]

    # -- OpenAPI ---------------------------------------------------------------------------------
    def _spec(self, path: str, spec: dict | None) -> list[Finding]:
        title = f"{self.title}: API definition"
        if spec is None:
            return []
        total, open_writes, schemes = assess_spec(spec)
        if total == 0:
            return []
        if not schemes:
            return [make_finding(
                "API-SPEC", f"{title}: no authentication scheme declared", Status.FAIL, Severity.LOW, 0.5,
                f"{path} describes {total} operation(s) but declares no security scheme",
                "The documentation says nothing about authentication. This may only be a documentation "
                "gap, which is why confidence is low.",
                "Declare security schemes and apply them to protected operations.")]
        if open_writes:
            shown = "; ".join(open_writes[:3])
            return [make_finding(
                "API-SPEC", f"{title}: state-changing operations without security", Status.FAIL,
                Severity.LOW, 0.5,
                f"{path}: {len(open_writes)} of {total} operation(s) change state and declare no "
                f"security requirement (e.g. {shown})",
                "The definition itself shows write operations that are documented as open. Whether the "
                "server really accepts anonymous requests was not tested.",
                "Add a security requirement to every state-changing operation.")]
        return [make_finding(
            "API-SPEC", title, Status.PASS, Severity.INFO, 0.6,
            f"{path}: all state-changing operations declare a security requirement ({total} operations)",
            "The documented API protects its write operations.",
            "Do not publish the definition on production systems unless it is meant to be public.")]
