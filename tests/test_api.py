"""API checks with synthetic responses (no real network)."""

from __future__ import annotations

import json

import httpx
import pytest

from catscan.checks.api import (
    SENSITIVE_ROUTES,
    ApiCheck,
    assess_spec,
    looks_like_json,
    sensitive_field_names,
)
from catscan.core.engine import run_scan
from catscan.core.http import HttpResult, ScopedClient
from catscan.core.models import Severity, Status
from catscan.core.scope import RequestBudget, ScopePolicy
from tests.helpers import TARGET, by_id

JSON = {"content-type": "application/json; charset=utf-8"}
HTML = {"content-type": "text/html"}


def api_scan(routes, *, default=(404, HTML, "<html>Not found</html>"), log=None, policy=None, target=TARGET):
    """``routes`` maps a path (with query) to (status, headers, body)."""

    def handler(request: httpx.Request) -> httpx.Response:
        if log is not None:
            log.append((request.method, request.url.raw_path.decode()))
        status, headers, body = routes.get(request.url.raw_path.decode(), default)
        extra = {}
        if request.headers.get("origin") and "cors" in routes:
            extra = routes["cors"][1]
        return httpx.Response(status, headers={**headers, **extra}, text=body)

    policy = policy or ScopePolicy()
    with ScopedClient(policy, RequestBudget(60), transport=httpx.MockTransport(handler)) as client:
        return run_scan(target, client, checks=[ApiCheck()])


def test_no_api_surface_is_not_applicable():
    report = api_scan({})
    assert [f.check_id for f in report.findings] == ["API-000"]
    assert report.findings[0].status is Status.NOT_APPLICABLE


def test_single_page_app_fallback_is_not_an_api():
    spa = (200, HTML, "<html><app-root></app-root></html>")
    report = api_scan({}, default=spa)
    assert [f.check_id for f in report.findings] == ["API-000"]


def test_anonymous_access_to_user_route_is_high():
    routes = {"/api/Products": (200, JSON, '{"data": []}'), "/api/Users": (200, JSON, '{"data": [1]}')}
    f = by_id(api_scan(routes).findings)
    assert f["API-AUTH-USERS"].status is Status.FAIL and f["API-AUTH-USERS"].severity is Severity.HIGH
    assert "body not stored" in f["API-AUTH-USERS"].evidence and '"data"' not in f["API-AUTH-USERS"].evidence


def test_protected_routes_pass():
    routes = {"/api/Products": (200, JSON, "[]")}
    routes.update({r.path: (401, JSON, '{"error": "unauthorised"}') for r in SENSITIVE_ROUTES})
    f = by_id(api_scan(routes).findings)
    assert f["API-AUTH"].status is Status.PASS


def test_routes_that_do_not_exist_are_not_applicable_not_pass():
    f = by_id(api_scan({"/api/Products": (200, JSON, "[]")}).findings)
    assert f["API-AUTH-000"].status is Status.NOT_APPLICABLE


def test_catch_all_json_answers_do_not_cause_false_positives():
    everything = (200, JSON, '{"ok": true}')
    f = by_id(api_scan({}, default=everything).findings)
    assert f["API-AUTH-000"].status is Status.INCONCLUSIVE
    assert not any(k.startswith("API-AUTH-") and k != "API-AUTH-000" for k in f)


def test_html_200_on_sensitive_route_is_not_exposure():
    routes = {"/api/Products": (200, JSON, "[]"), "/api/Users": (200, HTML, "<html>app</html>")}
    assert "API-AUTH-USERS" not in by_id(api_scan(routes).findings)


def test_sensitive_field_names_are_reported_without_values():
    body = '{"data": [{"email": "a@b.c", "password": "S3cretValue", "authToken": "abcdef"}]}'
    routes = {"/api/Products": (200, JSON, "[]"), "/api/Users": (200, JSON, body)}
    f = by_id(api_scan(routes).findings)["API-FIELDS"]
    assert f.status is Status.FAIL
    assert "password" in f.evidence and "authToken" in f.evidence
    assert "S3cretValue" not in f.evidence and "abcdef" not in f.evidence and "a@b.c" not in f.evidence


def test_field_name_helper_works_on_truncated_json():
    assert sensitive_field_names('{"id":1,"passwordHash":"x","na') == ["passwordHash"]
    assert sensitive_field_names('{"id":1,"title":"x"}') == []


def test_json_with_html_content_type_is_flagged():
    routes = {"/api/Products": (200, HTML, '{"data": []}')}
    f = by_id(api_scan(routes).findings)
    assert f["API-CTYPE"].status is Status.FAIL and f["API-CTYPE"].severity is Severity.LOW


def test_json_with_json_content_type_passes():
    f = by_id(api_scan({"/api/Products": (200, JSON, "[]")}).findings)
    assert f["API-CTYPE"].status is Status.PASS


def test_error_route_with_stack_trace_is_medium():
    trace = "<pre>Error: x\n    at handle (/app/node_modules/express/lib/router.js:10:5)</pre>"
    routes = {"/api/Products": (200, JSON, "[]"), "/rest/catscan-probe-404": (500, HTML, trace)}
    f = by_id(api_scan(routes).findings)["API-ERROR"]
    assert f.status is Status.FAIL and f.severity is Severity.MEDIUM
    assert "node_modules" in f.evidence and "router.js" not in f.evidence


def test_clean_error_pages_pass():
    routes = {"/api/Products": (200, JSON, "[]"), "/api/catscan-probe-404": (404, JSON, '{"error":"not found"}')}
    assert by_id(api_scan(routes).findings)["API-ERROR"].status is Status.PASS


def test_api_cors_reflection_is_reported_with_api_prefix():
    origin = "https://catscan-probe.invalid"
    routes = {"/api/Products": (200, JSON, "[]"),
              "cors": (0, {"access-control-allow-origin": origin}, "")}
    f = by_id(api_scan(routes).findings)["API-CORS-001"]
    assert f.status is Status.FAIL and "reflected origin" in f.title


def test_rate_limit_headers_pass_and_absence_is_only_inconclusive():
    with_headers = {"/api/Products": (200, {**JSON, "ratelimit-limit": "100"}, "[]")}
    assert by_id(api_scan(with_headers).findings)["API-RATE"].status is Status.PASS
    without = by_id(api_scan({"/api/Products": (200, JSON, "[]")}).findings)["API-RATE"]
    assert without.status is Status.INCONCLUSIVE and "flood" not in without.title


def spec(security_schemes=True, write_secured=False):
    doc = {"openapi": "3.0.0",
           "paths": {"/items": {"get": {}, "post": {"security": [{"k": []}]} if write_secured else {}}}}
    if security_schemes:
        doc["components"] = {"securitySchemes": {"k": {"type": "apiKey"}}}
    return json.dumps(doc)


@pytest.mark.parametrize(
    "doc,status,needle",
    [
        (spec(security_schemes=False), Status.FAIL, "no security scheme"),
        (spec(write_secured=False), Status.FAIL, "POST /items"),
        (spec(write_secured=True), Status.PASS, "all state-changing"),
    ],
)
def test_openapi_definition_is_assessed(doc, status, needle):
    routes = {"/api/Products": (200, JSON, "[]"), "/openapi.json": (200, JSON, doc)}
    f = by_id(api_scan(routes).findings)["API-SPEC"]
    assert f.status is status and needle in f.evidence


def test_unparseable_definition_is_ignored():
    routes = {"/api/Products": (200, JSON, "[]"), "/openapi.json": (200, JSON, "{not json")}
    assert "API-SPEC" not in by_id(api_scan(routes).findings)


def test_assess_spec_counts_operations():
    total, open_writes, schemes = assess_spec(json.loads(spec()))
    assert (total, open_writes, schemes) == (2, ["POST /items"], True)


def test_only_get_requests_are_sent_and_no_body_is_quoted():
    log: list = []
    routes = {"/api/Products": (200, JSON, '{"secret": "TopSecretValue"}'),
              "/api/Users": (200, JSON, '{"password": "TopSecretValue"}')}
    report = api_scan(routes, log=log)
    assert {m for m, _ in log} == {"GET"}
    assert "TopSecretValue" not in json.dumps(report.to_dict())


def test_passive_profile_never_requests_data_routes():
    log: list = []
    policy = ScopePolicy(remote_hosts=frozenset({"lab.example.org"}))
    routes = {"/api": (200, JSON, "{}"), "/api/Users": (200, JSON, '{"password": "x"}')}
    report = api_scan(routes, log=log, policy=policy, target="https://lab.example.org")
    requested = {path for _, path in log}
    assert not requested & {r.path for r in SENSITIVE_ROUTES}
    f = by_id(report.findings)
    assert f["API-AUTH-000"].status is Status.INCONCLUSIVE and "passive" in f["API-AUTH-000"].evidence
    assert f["API-FIELDS"].status is Status.INCONCLUSIVE


def test_check_keeps_no_state_between_scans():
    check = ApiCheck()
    routes = {"/api/Products": (200, JSON, "[]"), "/api/Users": (200, JSON, '{"password": "x"}')}

    def once(r):
        def handler(req):
            status, headers, body = r.get(req.url.raw_path.decode(), (404, HTML, ""))
            return httpx.Response(status, headers=headers, text=body)
        with ScopedClient(ScopePolicy(), RequestBudget(60), transport=httpx.MockTransport(handler)) as c:
            return run_scan(TARGET, c, checks=[check])

    assert "API-FIELDS" in {f.check_id for f in once(routes).findings if f.status is Status.FAIL}
    clean = by_id(once({"/api/Products": (200, JSON, "[]")}).findings)
    assert clean["API-FIELDS"].status is not Status.FAIL


def test_looks_like_json_helper():
    ok = HttpResult("u", 200, httpx.Headers(JSON), "[]")
    spa = HttpResult("u", 200, httpx.Headers(HTML), "<html><app-root></app-root></html>")
    mislabelled = HttpResult("u", 200, httpx.Headers(HTML), '{"a": 1}')
    missing = HttpResult("u", 404, httpx.Headers(JSON), "{}")
    assert looks_like_json(ok) and looks_like_json(mislabelled)
    assert not looks_like_json(spa) and not looks_like_json(missing)
