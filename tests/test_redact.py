from __future__ import annotations

from shared.redact import REDACTED, redact_mapping, redact_text


def test_redact_mapping_nested_token() -> None:
    data = {
        "device_id": "abc",
        "device_token": "super-secret-token-value",
        "nested": {"authorization": "Bearer abc.def"},
    }
    out = redact_mapping(data)
    assert out["device_id"] == "abc"
    assert out["device_token"] == REDACTED
    assert out["nested"]["authorization"] == REDACTED
    assert data["device_token"] == "super-secret-token-value"


def test_redact_text_bearer_and_json() -> None:
    text = 'Authorization: Bearer secret-token-value-here\n{"device_token":"another-secret-token"}'
    out = redact_text(text, extra_secrets=["secret-token-value-here"])
    assert "secret-token-value-here" not in out
    assert "another-secret-token" not in out
    assert REDACTED in out
