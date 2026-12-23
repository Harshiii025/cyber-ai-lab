import pytest
from backend.app.analyzer import analyze_message,analyze_url
from backend.app import threat_intel

def test_https_url_without_signals_is_low():
    result=analyze_url("https://example.com")
    assert result["kind"]=="url" and result["risk"]=="low"
    assert result["reputation"]["status"]=="not_configured"

def test_http_url_has_warning():
    assert any("HTTP" in item for item in analyze_url("http://example.com")["findings"])

def test_url_with_userinfo_is_flagged():
    assert analyze_url("https://trusted.example@evil.example/login")["risk"] in {"suspicious","high"}

@pytest.mark.parametrize("url",["javascript:alert(1)","ftp://example.com","https://example.com:bad"])
def test_invalid_urls_are_rejected(url):
    with pytest.raises(ValueError): analyze_url(url)

def test_message_asking_for_otp_is_flagged():
    assert analyze_message("Your account is blocked. Share your OTP immediately.")["risk"]=="high"

def test_upi_collect_request_is_flagged():
    assert analyze_message("Approve payment request and enter your UPI PIN to receive refund")["risk"]=="high"

def test_empty_message_rejected():
    with pytest.raises(ValueError): analyze_message("   ")

def test_reputation_no_match_is_reported(monkeypatch):
    monkeypatch.setattr(threat_intel,"check_url_reputation",lambda url:{"provider":"Google Safe Browsing","status":"no_match","matches":[]})
    result=threat_intel.apply_reputation(analyze_url("https://example.com"),"https://example.com")
    assert result["reputation"]["status"]=="no_match"
    assert any("not a guarantee" in item for item in result["findings"])

def test_malicious_reputation_overrides_local_score(monkeypatch):
    monkeypatch.setattr(threat_intel,"check_url_reputation",lambda url:{"provider":"Google Safe Browsing","status":"malicious","matches":[{"threat_type":"SOCIAL_ENGINEERING","platform":"ANY_PLATFORM"}]})
    result=threat_intel.apply_reputation(analyze_url("https://example.com"),"https://example.com")
    assert result["risk"]=="high" and result["score"]==100
