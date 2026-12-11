import pytest

from catscan.core.models import Finding, Severity, Status, mask


def make(**overrides):
    base = {
        "check_id": "X-1", "title": "t", "status": Status.FAIL, "severity": Severity.LOW,
        "confidence": 0.8, "evidence": "e", "risk_rationale": "r", "remediation": "fix",
    }
    base.update(overrides)
    return Finding(**base)


def test_confidence_out_of_range_rejected():
    with pytest.raises(ValueError):
        make(confidence=1.5)
    with pytest.raises(ValueError):
        make(confidence=-0.1)


def test_to_dict_uses_plain_values():
    d = make().to_dict()
    assert d["status"] == "fail" and d["severity"] == "low"
    assert set(d) >= {"check_id", "timestamp", "evidence", "risk_rationale", "remediation", "confidence"}


def test_dedupe_key_ignores_timestamp():
    a = make(timestamp="2026-01-01T00:00:00+00:00")
    b = make(timestamp="2026-01-02T00:00:00+00:00")
    assert a.dedupe_key() == b.dedupe_key()
    assert a.dedupe_key() != make(evidence="other").dedupe_key()


def test_mask_hides_sensitive_values():
    assert mask("sessionid=abcdef123456") == "sess****"
    assert mask("abc") == "***"
    assert mask("") == ""
    assert "123456" not in mask("sessionid=abcdef123456")
