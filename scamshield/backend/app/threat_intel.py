"""Optional URL reputation providers. Neither provider visits the submitted URL."""
from __future__ import annotations

import base64
import os

import httpx

SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls/"


def check_url_reputation(url: str) -> dict:
    key = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
    result = {"provider": "Google Safe Browsing", "status": "not_configured", "matches": []}
    if not key:
        return result
    payload = {
        "client": {"clientId": "scamshield", "clientVersion": "0.4.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        response = httpx.post(
            SAFE_BROWSING_ENDPOINT, params={"key": key}, json=payload,
            timeout=httpx.Timeout(4.0, connect=2.0),
        )
        response.raise_for_status()
        matches = response.json().get("matches", [])
        if matches:
            result["status"] = "malicious"
            result["matches"] = [
                {"threat_type": item.get("threatType", "UNKNOWN"), "platform": item.get("platformType", "UNKNOWN")}
                for item in matches[:5]
            ]
        else:
            result["status"] = "no_match"
    except (httpx.HTTPError, ValueError, TypeError):
        result["status"] = "unavailable"
    return result


def check_virustotal_url(url: str) -> dict:
    """Look up a URL already known to VirusTotal; this does not submit or visit it."""
    key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    result = {"provider": "VirusTotal", "status": "not_configured", "stats": {}}
    if not key:
        return result

    # VirusTotal URL identifiers are URL-safe base64 without padding.
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        response = httpx.get(
            VIRUSTOTAL_URL_ENDPOINT + url_id,
            headers={"x-apikey": key},
            timeout=httpx.Timeout(5.0, connect=2.0),
        )
        if response.status_code == 404:
            result["status"] = "not_found"
            return result
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        raw_stats = attributes.get("last_analysis_stats", {})
        stats = {
            name: int(raw_stats.get(name, 0) or 0)
            for name in ("malicious", "suspicious", "harmless", "undetected", "timeout")
        }
        result["stats"] = stats
        result["status"] = "malicious" if stats["malicious"] else "suspicious" if stats["suspicious"] else "no_match"
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        result["status"] = "unavailable"
    return result


def apply_reputation(result: dict, url: str) -> dict:
    rep = check_url_reputation(url)
    result["reputation"] = rep
    if rep["status"] == "malicious":
        result.update(score=100, risk="high", title="Known malicious destination reported",
                      summary="A threat-intelligence provider reported this URL. Do not open it.")
        result["findings"].insert(0, "Google Safe Browsing reports this URL as a known threat: " +
                                  ", ".join(item["threat_type"] for item in rep["matches"]) + ".")
    elif rep["status"] == "no_match":
        result["findings"].append("Google Safe Browsing returned no known-threat match. This is not a guarantee that the URL is safe.")
    elif rep["status"] == "unavailable":
        result["findings"].append("Google Safe Browsing lookup was unavailable; local heuristic results are shown instead.")
    else:
        result["findings"].append("Google Safe Browsing is not configured; only local checks were used.")

    vt = check_virustotal_url(url)
    result["virustotal"] = vt
    if vt["status"] == "malicious":
        result.update(score=100, risk="high", title="VirusTotal reports malicious detections",
                      summary="VirusTotal reports this URL as malicious. Do not open it.")
        result["findings"].insert(0, "VirusTotal reports " + str(vt["stats"].get("malicious", 0)) +
                                  " security-vendor detection(s) for this URL.")
    elif vt["status"] == "suspicious":
        result["score"] = max(result["score"], 50)
        if result["risk"] != "high":
            result["risk"] = "suspicious"
        result["title"] = "VirusTotal reports suspicious detections"
        result["findings"].insert(0, "VirusTotal reports " + str(vt["stats"].get("suspicious", 0)) +
                                  " suspicious vendor detection(s). Treat this URL with caution.")
    elif vt["status"] == "no_match":
        result["findings"].append("VirusTotal returned no malicious or suspicious detections. This is not a safety guarantee.")
    elif vt["status"] == "not_found":
        result["findings"].append("VirusTotal has no existing analysis for this URL; SCAMSHIELD did not submit it for scanning.")
    elif vt["status"] == "unavailable":
        result["findings"].append("VirusTotal lookup was unavailable; other enabled checks are shown.")
    else:
        result["findings"].append("VirusTotal is not configured; no VirusTotal lookup was performed.")
    return result


def check_virustotal_file_hash(sha256: str) -> dict:
    """Look up a file hash only; never upload the file bytes."""
    import re

    result = {"provider": "VirusTotal", "status": "not_configured", "stats": {}}
    if not re.fullmatch(r"[a-fA-F0-9]{64}", sha256):
        result["status"] = "invalid_hash"
        return result
    key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not key:
        return result
    try:
        response = httpx.get(
            "https://www.virustotal.com/api/v3/files/" + sha256.lower(),
            headers={"x-apikey": key},
            timeout=httpx.Timeout(5.0, connect=2.0),
        )
        if response.status_code == 404:
            result["status"] = "not_found"
            return result
        response.raise_for_status()
        raw = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        stats = {name: int(raw.get(name, 0) or 0)
                 for name in ("malicious", "suspicious", "harmless", "undetected", "timeout")}
        result["stats"] = stats
        result["status"] = "malicious" if stats["malicious"] else "suspicious" if stats["suspicious"] else "no_match"
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        result["status"] = "unavailable"
    return result
