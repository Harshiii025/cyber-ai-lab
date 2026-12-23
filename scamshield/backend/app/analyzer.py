"""Explainable, offline-first scam signal analysis.

This module never opens or fetches a user-supplied URL.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "ow.ly",
}
SUSPICIOUS_TERMS = {
    "verify", "verification", "kyc", "urgent", "suspend", "blocked",
    "claim", "prize", "winner", "refund", "payment", "bank", "update",
    "free", "gift", "reward", "otp", "password", "wallet",
}
MESSAGE_PATTERNS = [
    (r"\b(otp|one.?time password)\b", "The message mentions an OTP. Never share one with another person."),
    (r"\b(urgent|immediately|within \d+ hours?|act now)\b", "It uses urgency or pressure to make you act quickly."),
    (r"\b(kyc|account.{0,20}(block|suspend| बंद)|\bblocked\b|\bsuspend(ed)?\b)", "It threatens account restriction or asks for account verification."),
    (r"\b(prize|lottery|winner|won|gift card|free reward)\b", "It uses a prize or reward claim, a common social-engineering lure."),
    (r"\b(click|tap|open)\b.{0,35}\b(link|here|below)\b", "It urges you to open a link."),
    (r"\b(send|pay|transfer)\b.{0,35}\b(money|fee| रुपये|inr|upi)\b", "It asks for a payment or transfer."),
    (r"\b(refund|cashback)\b", "It mentions a refund or cashback that may be used as bait."),
]

def _risk(score: int) -> str:
    if score >= 55:
        return "high"
    if score >= 25:
        return "suspicious"
    return "low"

def analyze_url(raw_url: str) -> dict:
    value = raw_url.strip()
    if not value or len(value) > 2048:
        raise ValueError("Enter a URL between 1 and 2048 characters.")
    candidate = value if "://" in value else f"https://{value}"
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError as exc:
        raise ValueError("This URL is not formatted correctly.") from exc
    if parts.scheme not in {"http", "https"} or not host:
        raise ValueError("Only valid http:// or https:// web addresses can be checked.")
    score, findings = 0, []

    def flag(points: int, message: str):
        nonlocal score
        score += points
        findings.append(message)

    if parts.username or parts.password or "@" in parts.netloc:
        flag(35, "The address contains user-info or an @ symbol, which can disguise the real destination.")
    try:
        ipaddress.ip_address(host)
        flag(25, "The destination uses a raw IP address instead of a recognisable domain.")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        flag(25, "The domain uses punycode, which can be used in look-alike domain tricks.")
    if host in URL_SHORTENERS:
        flag(20, "This is a URL-shortening service, so the final destination is not visible here.")
    labels = host.split(".")
    if len(labels) >= 5:
        flag(15, "The domain has an unusually large number of subdomains.")
    if len(value) > 120:
        flag(10, "The URL is unusually long.")
    if parts.scheme == "http":
        flag(10, "The connection uses HTTP rather than encrypted HTTPS.")
    if port and port not in {80, 443}:
        flag(10, "The address specifies an uncommon web port.")
    matched = sorted(term for term in SUSPICIOUS_TERMS if term in value.lower())
    if matched:
        flag(min(25, 5 * len(matched)), "The URL contains pressure or account-related terms: " + ", ".join(matched[:5]) + ".")
    if not findings:
        findings.append("No warning signs were found by the basic local checks.")
    score = min(score, 100)
    return {
        "kind": "url", "risk": _risk(score), "score": score,
        "title": {"high": "High risk indicators found", "suspicious": "Some warning signs found", "low": "No known threats detected by these checks"}[_risk(score)],
        "summary": "This is a heuristic assessment, not a reputation lookup or a guarantee of safety.",
        "findings": findings,
        "checked_value": value,
    }

def analyze_message(message: str) -> dict:
    value = message.strip()
    if not value or len(value) > 5000:
        raise ValueError("Enter a message between 1 and 5000 characters.")
    findings = []
    score = 0
    for pattern, explanation in MESSAGE_PATTERNS:
        if re.search(pattern, value, flags=re.IGNORECASE):
            findings.append(explanation)
            score += 18 if len(findings) <= 2 else 10
    urls = re.findall(r"(?:https?://|www\.)\S+", value, flags=re.IGNORECASE)
    if urls:
        findings.append("The message contains a link. Check its destination separately before opening it.")
        score += 15
    if re.search(r"\b(share|send|tell me)\b.{0,25}\b(otp|pin|password)\b", value, flags=re.IGNORECASE):
        findings.append("It appears to request confidential authentication information. Never share OTPs, PINs or passwords.")
        score += 30
    score = min(score, 100)
    risk = _risk(score)
    if not findings:
        findings.append("No common scam phrases were detected. This does not prove the sender or message is genuine.")
    return {
        "kind": "message", "risk": risk, "score": score,
        "title": {"high": "High risk indicators found", "suspicious": "Some warning signs found", "low": "No common scam patterns detected"}[risk],
        "summary": "Message analysis looks for common pressure tactics. It cannot authenticate the sender.",
        "findings": findings,
        "checked_value": value[:180] + ("…" if len(value) > 180 else ""),
    }
