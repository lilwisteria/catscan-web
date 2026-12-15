"""Opt-in remote host: exact name, https, port 443 only; profile defaults; request pacing."""

from __future__ import annotations

import httpx
import pytest

from catscan.checks.headers import SecurityHeadersCheck
from catscan.core.engine import run_scan
from catscan.core.http import ScopedClient
from catscan.core.scope import RequestBudget, ScopeError, ScopePolicy
from catscan.core.session import REMOTE_BUDGET, REMOTE_BUDGET_CAP, build_client, build_policy

HOST = "challenge.phantom-lab.org"
POLICY = ScopePolicy(remote_hosts=frozenset({HOST}))


def test_remote_host_is_refused_by_default():
    with pytest.raises(ScopeError):
        ScopePolicy().validate(f"https://{HOST}/")


@pytest.mark.parametrize("url", [f"https://{HOST}", f"https://{HOST}/", f"https://{HOST}:443/x?y=1"])
def test_listed_host_is_accepted_over_https(url):
    assert POLICY.validate(url) == url


@pytest.mark.parametrize(
    "url",
    [
        f"http://{HOST}/",  # not https
        f"https://{HOST}:8443/",  # other port
        f"https://www.{HOST}/",  # subdomain
        f"https://{HOST}.evil.com/",  # look-alike
        f"https://{HOST}@evil.com/",  # userinfo trick
        f"https://user:pw@{HOST}/",  # credentials
        "https://other.phantom-lab.org/",  # sibling host
        "https://example.com/",
        f"ftp://{HOST}/",
        "https://93.184.216.34/",  # IP literal that is not loopback
    ],
)
def test_everything_else_stays_refused(url):
    with pytest.raises(ScopeError):
        POLICY.validate(url)


@pytest.mark.parametrize("bad", ["*.phantom-lab.org", "https://x.org", "x.org/path", "X.ORG", "127.0.0.1",
                                 "x.org:443", "", "localhost", "x.org.", "a b.org"])
def test_invalid_allow_list_entries_are_rejected(bad):
    with pytest.raises(ValueError):
        ScopePolicy(remote_hosts=frozenset({bad}))


def test_loopback_rules_are_unchanged_when_a_host_is_allowed():
    assert POLICY.validate("http://127.0.0.1:3000/") == "http://127.0.0.1:3000/"
    with pytest.raises(ScopeError):
        POLICY.validate("http://localhost:3000/")


def test_redirect_to_another_host_is_not_followed():
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://evil.example/"})

    with ScopedClient(POLICY, RequestBudget(5), transport=httpx.MockTransport(handler)) as client:
        res = client.get(f"https://{HOST}/")
    assert res.redirect_blocked_to == "https://evil.example/"
    assert calls == [f"https://{HOST}/"]


def test_is_remote_only_for_listed_hosts():
    assert POLICY.is_remote(f"https://{HOST}/x")
    assert not POLICY.is_remote("http://127.0.0.1:3000/")
    assert not POLICY.is_remote("https://example.com/")


def test_remote_profile_has_smaller_budget_and_enforced_delay():
    client = build_client(f"https://{HOST}", POLICY, max_requests=500, delay=0.0)
    assert client.budget.max_requests == REMOTE_BUDGET_CAP and client.min_interval >= 0.5
    default = build_client(f"https://{HOST}", POLICY)
    assert default.budget.max_requests == REMOTE_BUDGET and default.min_interval == 1.0


def test_local_profile_keeps_old_defaults():
    client = build_client("http://127.0.0.1:3000", POLICY)
    assert client.budget.max_requests == 50 and client.min_interval == 0.0


def test_build_policy_validates_hosts():
    assert build_policy(None, [HOST]).is_remote(f"https://{HOST}")
    with pytest.raises(ValueError):
        build_policy(None, ["*.org"])


def test_requests_are_paced(monkeypatch):
    sleeps = []
    clock = [100.0]
    monkeypatch.setattr("catscan.core.http.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("catscan.core.http.time.sleep", lambda s: (sleeps.append(round(s, 2)), clock.__setitem__(0, clock[0] + s)))

    def handler(request):
        return httpx.Response(200, text="ok")

    with ScopedClient(POLICY, RequestBudget(5), transport=httpx.MockTransport(handler), min_interval=1.0) as c:
        c.get(f"https://{HOST}/a")
        c.get(f"https://{HOST}/b")
    assert sleeps == [1.0] or sleeps == [pytest.approx(1.0)]


def test_scan_of_allowed_host_sets_passive_profile_and_uses_only_get():
    seen = []

    def handler(request):
        seen.append(request.method)
        return httpx.Response(404, text="nope")

    client = build_client(f"https://{HOST}", POLICY, delay=0.5, transport=httpx.MockTransport(handler))
    client.min_interval = 0.0  # keep the test fast; pacing is covered above
    with client:
        # Only the header check: the TLS check would open a real socket to the named host.
        run_scan(f"https://{HOST}", client, checks=[SecurityHeadersCheck()])
    assert seen and set(seen) <= {"GET", "HEAD", "OPTIONS"}
