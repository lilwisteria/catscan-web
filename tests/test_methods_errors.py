"""Synthetic responses for MTH (OPTIONS) and ERR (error page) checks."""

from __future__ import annotations

import httpx
import pytest

from catscan.checks.errors import ErrorPageCheck, find_leaks
from catscan.checks.methods import MethodsCheck
from catscan.core.engine import run_scan
from catscan.core.models import Status
from tests.helpers import TARGET, by_id, make_client


def scan(handler, check):
    with make_client(handler) as client:
        return run_scan(TARGET, client, checks=[check])


def options(allow=None, acam=None, status=204):
    def handler(req):
        assert req.method == "OPTIONS"
        h = {}
        if allow:
            h["allow"] = allow
        if acam:
            h["access-control-allow-methods"] = acam
        return httpx.Response(status, headers=h)
    return handler


def test_trace_advertised_is_medium_fail():
    f = by_id(scan(options("GET,HEAD,TRACE"), MethodsCheck()).findings)["MTH-001"]
    assert f.status is Status.FAIL and f.severity.value == "medium"


def test_write_methods_are_info_with_low_confidence():
    f = by_id(scan(options(acam="GET,PUT,DELETE"), MethodsCheck()).findings)["MTH-002"]
    assert f.status is Status.FAIL and f.severity.value == "info" and f.confidence <= 0.5
    assert "not tested" in f.evidence


def test_safe_methods_pass():
    f = by_id(scan(options("GET,HEAD,OPTIONS"), MethodsCheck()).findings)["MTH-001"]
    assert f.status is Status.PASS


def test_no_allow_info_is_not_applicable():
    f = by_id(scan(options(), MethodsCheck()).findings)["MTH-000"]
    assert f.status is Status.NOT_APPLICABLE


def test_methods_timeout_is_inconclusive():
    def handler(req):
        raise httpx.ReadTimeout("slow")
    assert by_id(scan(handler, MethodsCheck()).findings)["MTH-000"].status is Status.INCONCLUSIVE


def test_only_safe_methods_can_be_sent():
    with make_client(lambda r: httpx.Response(200)) as client, pytest.raises(ValueError):
        client.request("DELETE", TARGET)


TRACE_BODY = "Error: bad\n    at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)"


def test_error_page_with_stack_trace_fails_and_is_not_quoted():
    rep = scan(lambda r: httpx.Response(500, text=TRACE_BODY), ErrorPageCheck())
    f = by_id(rep.findings)["ERR-001"]
    assert f.status is Status.FAIL
    assert "layer.js" not in f.evidence and "/app/" not in f.evidence


def test_clean_error_page_passes():
    rep = scan(lambda r: httpx.Response(400, text="Bad request"), ErrorPageCheck())
    assert by_id(rep.findings)["ERR-001"].status is Status.PASS


def test_non_error_response_is_inconclusive():
    rep = scan(lambda r: httpx.Response(200, text="ok"), ErrorPageCheck())
    assert by_id(rep.findings)["ERR-000"].status is Status.INCONCLUSIVE


def test_error_check_connection_error_is_inconclusive():
    def handler(req):
        raise httpx.ConnectError("refused")
    assert by_id(scan(handler, ErrorPageCheck()).findings)["ERR-000"].status is Status.INCONCLUSIVE


def test_find_leaks_patterns():
    assert "python traceback" in find_leaks("Traceback (most recent call last):")
    assert find_leaks("plain text") == []
