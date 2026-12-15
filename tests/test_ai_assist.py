"""AI assistance: what is shared, what is not, and that the network is only used on request."""

from __future__ import annotations

import json

import httpx
import pytest

from catscan.analysis import ai_assist as ai
from catscan.analysis.ai_assist import AnalysisError, build_prompt, prepare, request_analysis, scrub

REPORT = {
    "target": "http://127.0.0.1:3000",
    "findings": [
        {"check_id": "HDR-001", "title": "CSP missing", "status": "fail", "severity": "low",
         "confidence": 0.9, "evidence": "no CSP header", "remediation": "add CSP",
         "risk_rationale": "SECRET-RATIONALE-NOT-SHARED", "timestamp": "2026-12-14T10:00:00+00:00"},
        {"check_id": "CKE-000", "title": "cookies", "status": "inconclusive", "severity": "info",
         "confidence": 0.8, "evidence": "no cookies", "remediation": "n/a"},
    ],
}


def test_only_whitelisted_fields_are_prepared():
    p = prepare(REPORT)
    assert set(p.findings[0]) == {"check_id", "title", "status", "severity", "confidence", "evidence",
                                  "remediation"}
    assert "SECRET-RATIONALE-NOT-SHARED" not in build_prompt(p)


def test_scrub_hides_emails_and_long_tokens():
    text = "mail me at someone@example.com token=abcdefghijklmnopqrstuvwxyz0123456789ABCD end"
    out = scrub(text)
    assert "someone@example.com" not in out and "abcdefghijklmnopqrstuvwxyz0123456789ABCD" not in out
    assert scrub("Content-Security-Policy header missing") == "Content-Security-Policy header missing"


def test_evidence_is_scrubbed_before_it_reaches_the_prompt():
    report = {"target": "t", "findings": [{"check_id": "X", "title": "t", "status": "fail",
                                           "severity": "low", "confidence": 1, "evidence":
                                           "contact admin@lab.example", "remediation": "r"}]}
    assert "admin@lab.example" not in build_prompt(prepare(report))


def test_prompt_contains_the_safety_rules_and_language():
    prompt = build_prompt(prepare(REPORT), lang="tr")
    assert "Turkish" in prompt and "Do not change any status" in prompt
    assert "never describe it as passed or failed" in prompt
    assert "Do not give instructions for attacking" in prompt


@pytest.mark.parametrize("bad", [[], {}, {"findings": "x"}, "text", None])
def test_not_a_report_is_rejected(bad):
    with pytest.raises(AnalysisError):
        prepare(bad)


def test_report_hash_identifies_the_source_bytes():
    raw = json.dumps(REPORT).encode()
    assert prepare(REPORT, raw).report_sha256 == __import__("hashlib").sha256(raw).hexdigest()


def fake_api(status=200, payload=None, capture=None):
    def handler(request: httpx.Request) -> httpx.Response:
        if capture is not None:
            capture.append(request)
        return httpx.Response(status, json=payload if payload is not None else
                              {"content": [{"type": "text", "text": "Fix CSP first."}]})
    return httpx.MockTransport(handler)


def test_request_goes_only_to_the_ai_host_with_the_key_in_a_header():
    seen: list[httpx.Request] = []
    text = request_analysis("prompt", "sk-test-key", transport=fake_api(capture=seen))
    assert text == "Fix CSP first."
    req = seen[0]
    assert req.url.host == ai.API_HOST and req.method == "POST"
    assert req.headers["x-api-key"] == "sk-test-key"
    assert "sk-test-key" not in req.content.decode()
    assert json.loads(req.content)["model"] == ai.DEFAULT_MODEL


def test_missing_key_means_no_request_at_all():
    seen: list = []
    with pytest.raises(AnalysisError, match="ANTHROPIC_API_KEY"):
        request_analysis("p", "", transport=fake_api(capture=seen))
    assert seen == []


@pytest.mark.parametrize("status", [401, 429, 500])
def test_http_errors_become_clean_messages_without_the_key(status):
    with pytest.raises(AnalysisError) as exc:
        request_analysis("p", "sk-secret-key", transport=fake_api(status=status))
    assert str(status) in str(exc.value) and "sk-secret-key" not in str(exc.value)


def test_network_failure_is_reported_without_details():
    def boom(request):
        raise httpx.ConnectError("dns failed for sk-secret-key")
    with pytest.raises(AnalysisError) as exc:
        request_analysis("p", "sk-secret-key", transport=httpx.MockTransport(boom))
    assert "sk-secret-key" not in str(exc.value)


@pytest.mark.parametrize("payload", [{"content": []}, {"nope": 1}, {"content": [{"type": "image"}]}])
def test_unexpected_answers_are_rejected(payload):
    with pytest.raises(AnalysisError):
        request_analysis("p", "k", transport=fake_api(payload=payload))


def test_output_is_labelled_as_ai_generated_and_advisory():
    p = prepare(REPORT)
    md = ai.render_markdown("text", p, "model-x")
    assert "AI-generated" in md and "advisory only" in md and p.report_sha256 in md
    assert "paste everything below" in ai.render_prompt_file("prompt", p)
