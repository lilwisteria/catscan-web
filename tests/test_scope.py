import httpx
import pytest

from catscan.core.scope import BudgetExceededError, RequestBudget, ScopeError, ScopePolicy
from tests.helpers import make_client

IN_SCOPE = [
    "http://127.0.0.1:3000",
    "http://127.0.0.1:3000/rest/products",
    "https://127.0.0.1:3000/",
    "http://[::1]:3000/",
]

OUT_OF_SCOPE = [
    "http://example.com:3000/",  # external host
    "http://localhost:3000/",  # name instead of loopback IP literal
    "http://127.0.0.1.evil.com:3000/",  # look-alike host
    "http://127.0.0.1:3000@evil.com/",  # userinfo trick
    "http://user:pw@127.0.0.1:3000/",  # credentials in URL
    "http://192.168.1.10:3000/",  # private LAN address
    "http://127.0.0.1:8080/",  # wrong port
    "http://127.0.0.1/",  # default port 80 not allowed
    "http://127.1:3000/",  # shorthand IP notation
    "ftp://127.0.0.1:3000/",  # scheme
    "file:///etc/passwd",
    "http://127.0.0.1:99999/",  # invalid port
    "",
]


@pytest.mark.parametrize("url", IN_SCOPE)
def test_in_scope_urls_accepted(url):
    assert ScopePolicy().validate(url) == url


@pytest.mark.parametrize("url", OUT_OF_SCOPE)
def test_out_of_scope_urls_rejected(url):
    with pytest.raises(ScopeError):
        ScopePolicy().validate(url)


def test_extra_port_must_be_allowed_explicitly():
    url = "http://127.0.0.1:8080/"
    with pytest.raises(ScopeError):
        ScopePolicy().validate(url)
    assert ScopePolicy(allowed_ports=frozenset({3000, 8080})).validate(url) == url


def test_out_of_scope_target_sends_no_request():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200)

    with make_client(handler) as client, pytest.raises(ScopeError):
        client.get("http://example.com/")
    assert calls == []


def test_budget_is_enforced():
    def handler(request):
        return httpx.Response(200, text="ok")

    with make_client(handler, budget=RequestBudget(2)) as client:
        client.get("http://127.0.0.1:3000/a")
        client.get("http://127.0.0.1:3000/b")
        with pytest.raises(BudgetExceededError):
            client.get("http://127.0.0.1:3000/c")


def test_in_scope_redirect_is_followed():
    def handler(request):
        if request.url.path == "/old":
            return httpx.Response(302, headers={"location": "/new"})
        return httpx.Response(200, text="new page")

    with make_client(handler) as client:
        res = client.get("http://127.0.0.1:3000/old")
    assert res.status_code == 200 and res.url.endswith("/new")


def test_out_of_scope_redirect_is_not_followed():
    seen_hosts = []

    def handler(request):
        seen_hosts.append(request.url.host)
        return httpx.Response(302, headers={"location": "http://evil.example/steal"})

    with make_client(handler) as client:
        res = client.get("http://127.0.0.1:3000/")
    assert res.redirect_blocked_to == "http://evil.example/steal"
    assert seen_hosts == ["127.0.0.1"]  # evil.example was never contacted


def test_redirect_loop_is_cut_off():
    def handler(request):
        return httpx.Response(302, headers={"location": "/loop"})

    with make_client(handler) as client:
        res = client.get("http://127.0.0.1:3000/loop")
    assert res.error == "too_many_redirects"


def test_timeout_and_connection_errors_become_results_not_exceptions():
    def timeout(request):
        raise httpx.ReadTimeout("slow", request=request)

    def refused(request):
        raise httpx.ConnectError("refused", request=request)

    with make_client(timeout) as client:
        assert client.get("http://127.0.0.1:3000/").error == "timeout"
    with make_client(refused) as client:
        assert client.get("http://127.0.0.1:3000/").error == "connection_error"


def test_redirect_keeps_request_headers_and_never_reuses_response_headers():
    requests = []

    def handler(request):
        requests.append(request)
        if request.url.path == "/old":
            return httpx.Response(302, headers={"location": "/new", "x-response-only": "1"})
        return httpx.Response(200, text="done")

    with make_client(handler) as client:
        res = client.get("http://127.0.0.1:3000/old", headers={"Origin": "https://probe.invalid"})
    assert res.status_code == 200 and len(requests) == 2
    assert requests[1].headers["origin"] == "https://probe.invalid"  # request header survives the hop
    assert "x-response-only" not in requests[1].headers  # response header never leaks into the request
