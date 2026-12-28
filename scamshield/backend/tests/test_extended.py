from io import BytesIO
import zipfile

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.analyzer import analyze_email, analyze_identifier
from backend.app.file_scanner import analyze_file_bytes

client = TestClient(app)


def test_identifier_masks_indian_mobile_number():
    result = analyze_identifier("+91 9876543210")
    assert result["details"]["masked_value"] == "******3210"
    assert result["details"]["reputation_checked"] is False


def test_identifier_recognises_upi_format_without_claiming_fraud():
    result = analyze_identifier("rahul@okaxis")
    assert result["details"]["type"] == "upi"
    assert result["risk"] == "low"
    assert "No bank or fraud-report database was queried." in result["findings"]


def test_email_reply_to_domain_mismatch_is_flagged():
    result = analyze_email(
        "Support <help@bank-example.com>",
        "replies@other-example.net",
        "Please verify",
        "Your account will be blocked. Share OTP immediately.",
    )
    assert result["risk"] == "high"
    assert any("Reply-To domain differs" in item for item in result["findings"])


def test_email_authentication_failure_is_flagged():
    result = analyze_email(
        "notice@example.com", "", "Account update", "Please review your account.",
        "spf=fail; dkim=fail; dmarc=fail",
    )
    assert result["risk"] == "high"
    assert any("SPF failure" in item for item in result["findings"])


def test_email_requires_some_content():
    try:
        analyze_email("", "", "", "")
    except ValueError as exc:
        assert "at least" in str(exc)
    else:
        raise AssertionError("Empty email input should be rejected")


def test_file_scanner_hashes_unknown_file_without_execution():
    result = analyze_file_bytes(b"sample text file", "note.txt", "text/plain")
    assert len(result["sha256"]) == 64
    assert result["details"]["filename"] == "note.txt"
    assert "not uploaded" in result["findings"][0] or "fingerprint" in result["findings"][0]


def test_file_scanner_detects_archive_traversal_and_script_entries():
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../outside.txt", "not extracted")
        archive.writestr("payload.js", "alert(1)")
    result = analyze_file_bytes(buffer.getvalue(), "sample.zip", "application/zip")
    assert result["risk"] in {"suspicious", "high"}
    assert result["details"]["path_traversal_entry_count"] == 1
    assert result["details"]["suspicious_entry_count"] == 1


def test_extended_api_routes_work_without_external_api_keys(monkeypatch):
    monkeypatch.delenv("SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)

    health = client.get("/api/health")
    assert health.status_code == 200

    email = client.post("/api/analyze/email", json={
        "sender": "support@example.com",
        "subject": "Hello",
        "body": "Please review this message.",
    })
    assert email.status_code == 200
    assert email.json()["kind"] == "email"

    identifier = client.post("/api/analyze/identifier", json={"identifier": "9876543210"})
    assert identifier.status_code == 200

    file = client.post(
        "/api/analyze/file",
        files={"file": ("readme.txt", b"hello world", "text/plain")},
    )
    assert file.status_code == 200
    assert file.json()["kind"] == "file"
    assert file.json()["reputation"]["status"] == "not_configured"
