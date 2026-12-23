import pytest

from backend.app.analyzer import analyze_message, analyze_url


def test_https_url_without_signals_is_low():
    result = analyze_url("https://example.com")
    assert result["kind"] == "url"
    assert result["risk"] == "low"


def test_http_url_has_warning():
    result = analyze_url("http://example.com")
    assert any("HTTP" in item for item in result["findings"])


def test_url_with_userinfo_is_flagged():
    result = analyze_url("https://trusted.example@evil.example/login")
    assert result["risk"] in {"suspicious", "high"}


def test_message_asking_for_otp_is_flagged():
    result = analyze_message("Your account is blocked. Share your OTP immediately.")
    assert result["risk"] == "high"


def test_empty_message_rejected():
    with pytest.raises(ValueError):
        analyze_message("   ")
