import pytest
from backend.app.analyzer import analyze_message, analyze_url
from backend.app import threat_intel


def test_https_url_without_signals_is_low():
    result = analyze_url("https://example.com")
    assert result["kind"] == "url" and result["risk"] == "low"
    assert result["reputation"]["status"] == "not_configured"


def test_http_url_has_warning():
    assert any("HTTP" in item for item in analyze_url("http://example.com")["findings"])


def test_url_with_userinfo_is_flagged():
    assert analyze_url("https://trusted.example@evil.example/login")["risk"] in {"suspicious", "high"}


@pytest.mark.parametrize("url", ["javascript:alert(1)", "ftp://example.com", "https://example.com:bad"])
def test_invalid_urls_are_rejected(url):
    with pytest.raises(ValueError):
        analyze_url(url)


def test_message_asking_for_otp_is_flagged():
    assert analyze_message("Your account is blocked. Share your OTP immediately.")["risk"] == "high"


def test_upi_collect_request_is_flagged():
    assert analyze_message("Approve payment request and enter your UPI PIN to receive refund")["risk"] == "high"


def test_empty_message_rejected():
    with pytest.raises(ValueError):
        analyze_message("   ")


def test_reputation_no_match_is_reported(monkeypatch):
    monkeypatch.setattr(threat_intel, "check_url_reputation",
                        lambda url: {"provider": "Google Safe Browsing", "status": "no_match", "matches": []})
    monkeypatch.setattr(threat_intel, "check_virustotal_url",
                        lambda url: {"provider": "VirusTotal", "status": "not_configured", "stats": {}})
    result = threat_intel.apply_reputation(analyze_url("https://example.com"), "https://example.com")
    assert result["reputation"]["status"] == "no_match"
    assert any("not a guarantee" in item for item in result["findings"])


def test_malicious_reputation_overrides_local_score(monkeypatch):
    monkeypatch.setattr(threat_intel, "check_url_reputation",
                        lambda url: {"provider": "Google Safe Browsing", "status": "malicious",
                                     "matches": [{"threat_type": "SOCIAL_ENGINEERING", "platform": "ANY_PLATFORM"}]})
    monkeypatch.setattr(threat_intel, "check_virustotal_url",
                        lambda url: {"provider": "VirusTotal", "status": "not_configured", "stats": {}})
    result = threat_intel.apply_reputation(analyze_url("https://example.com"), "https://example.com")
    assert result["risk"] == "high" and result["score"] == 100


def test_virustotal_malicious_result_raises_risk(monkeypatch):
    monkeypatch.setattr(threat_intel, "check_url_reputation",
                        lambda url: {"provider": "Google Safe Browsing", "status": "not_configured", "matches": []})
    monkeypatch.setattr(threat_intel, "check_virustotal_url",
                        lambda url: {"provider": "VirusTotal", "status": "malicious",
                                     "stats": {"malicious": 3, "suspicious": 0}})
    result = threat_intel.apply_reputation(analyze_url("https://example.com"), "https://example.com")
    assert result["virustotal"]["stats"]["malicious"] == 3
    assert result["risk"] == "high" and result["score"] == 100


def test_virustotal_suspicious_result_raises_risk(monkeypatch):
    monkeypatch.setattr(threat_intel, "check_url_reputation",
                        lambda url: {"provider": "Google Safe Browsing", "status": "not_configured", "matches": []})
    monkeypatch.setattr(threat_intel, "check_virustotal_url",
                        lambda url: {"provider": "VirusTotal", "status": "suspicious",
                                     "stats": {"malicious": 0, "suspicious": 2}})
    result = threat_intel.apply_reputation(analyze_url("https://example.com"), "https://example.com")
    assert result["risk"] == "suspicious" and result["score"] >= 50


def test_virustotal_not_found_is_not_called_safe(monkeypatch):
    monkeypatch.setattr(threat_intel, "check_url_reputation",
                        lambda url: {"provider": "Google Safe Browsing", "status": "not_configured", "matches": []})
    monkeypatch.setattr(threat_intel, "check_virustotal_url",
                        lambda url: {"provider": "VirusTotal", "status": "not_found", "stats": {}})
    result = threat_intel.apply_reputation(analyze_url("https://example.com"), "https://example.com")
    assert any("did not submit it" in item for item in result["findings"])


@pytest.mark.parametrize("message,language,expected", [
    ("आपका खाता बंद हो जाएगा, तुरंत KYC करें और OTP साझा करें", "hi", "खाता बंद"),
    ("ਤੁਹਾਡਾ ਖਾਤਾ ਬੰਦ ਹੋ ਜਾਵੇਗਾ, ਤੁਰੰਤ OTP ਸਾਂਝਾ ਕਰੋ", "pa", "ਖਾਤਾ ਬੰਦ"),
])
def test_hindi_and_punjabi_scam_phrases(message, language, expected):
    result = analyze_message(message, language)
    assert result["risk"] == "high"
    assert any(expected in finding for finding in result["findings"])


def test_upi_id_is_masked_and_not_labelled_as_fraud():
    result = analyze_message("Pay to rahul@ybl to receive your cashback")
    assert result["indicators"][0]["type"] == "possible_upi_id"
    assert result["indicators"][0]["masked"] == ["***@ybl"]
    assert "does not indicate fraud" in result["findings"][-1]


def test_phone_number_is_masked():
    result = analyze_message("Call me on 9876543210")
    assert result["indicators"][0]["type"] == "indian_mobile_number"
    assert result["indicators"][0]["masked"] == ["******3210"]



def test_virustotal_url_lookup_uses_encoded_identifier_and_api_key(monkeypatch):
    import base64

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    captured = {}

    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"data": {"attributes": {"last_analysis_stats": {
                "malicious": 1, "suspicious": 0, "harmless": 4, "undetected": 2
            }}}}

    def fake_get(url, headers, timeout):
        captured.update(url=url, headers=headers)
        return FakeResponse()

    monkeypatch.setattr(threat_intel.httpx, "get", fake_get)
    target = "https://example.com/path"
    result = threat_intel.check_virustotal_url(target)
    expected_id = base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")
    assert captured["url"] == threat_intel.VIRUSTOTAL_URL_ENDPOINT + expected_id
    assert captured["headers"]["x-apikey"] == "test-key"
    assert result["status"] == "malicious"
    assert result["stats"]["malicious"] == 1


def test_virustotal_not_configured_skips_network(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setattr(threat_intel.httpx, "get", lambda *args, **kwargs: pytest.fail("network must not be called"))
    assert threat_intel.check_virustotal_url("https://example.com")["status"] == "not_configured"
