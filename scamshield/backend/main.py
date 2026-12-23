from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import zipfile
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

app = FastAPI(
    title="SCAMSHIELD API",
    description="Privacy-conscious MVP for explaining common scam indicators.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Restrict this to your deployed frontend origin before production.
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

SUSPICIOUS_URL_TERMS = {
    "verify", "urgent", "kyc", "wallet", "claim", "prize", "bonus",
    "refund", "suspend", "password", "login", "update", "gift",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}
BRANDS = {"google", "paypal", "amazon", "microsoft", "apple", "sbi", "hdfc", "icici", "phonepe", "paytm"}
MESSAGE_RULES = [
    (r"\b(otp|one.time.password)\b", "Requests or references to an OTP", 24),
    (r"\b(share|send|tell|provide)\b.{0,35}\b(otp|pin|password|cvv)\b", "Asks the recipient to share a secret credential", 32),
    (r"\b(kyc|account).{0,35}\b(block|suspend|expire|verify)\b", "Uses account or KYC urgency", 20),
    (r"\b(click|tap|open)\b.{0,35}\b(link|here|below)\b", "Pressures the recipient to open a link", 12),
    (r"\b(prize|lottery|winner|reward|cashback)\b", "Unexpected prize or reward language", 16),
    (r"\b(police|arrest|legal action|warrant)\b", "Uses threats or intimidation", 20),
    (r"\b(remote access|screen sharing|anydesk|teamviewer)\b", "Requests remote access to a device", 28),
    (r"\b(refund|payment pending|receive money)\b", "Mentions a payment or refund that may be used as bait", 10),
]

class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=12000)
    language: str = "en"

class UrlRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    language: str = "en"

def result_level(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 30:
        return "suspicious"
    return "low"

def explain(score: int, findings: list[dict], language: str) -> str:
    if language == "hi":
        return {
            "high": "कई गंभीर जोखिम संकेत मिले। आगे बढ़ने से पहले स्वतंत्र रूप से सत्यापित करें।",
            "suspicious": "कुछ संदिग्ध संकेत मिले। लिंक या अनुरोध पर भरोसा करने से पहले जाँचें।",
            "low": "इस जाँच में कुछ सामान्य जोखिम संकेत मिले या नहीं मिले। इसका अर्थ पूरी सुरक्षा की गारंटी नहीं है।",
        }[result_level(score)]
    if language == "pa":
        return {
            "high": "ਕਈ ਗੰਭੀਰ ਖਤਰੇ ਦੇ ਸੰਕੇਤ ਮਿਲੇ ਹਨ। ਅੱਗੇ ਵਧਣ ਤੋਂ ਪਹਿਲਾਂ ਵੱਖਰੇ ਤੌਰ 'ਤੇ ਪੁਸ਼ਟੀ ਕਰੋ।",
            "suspicious": "ਕੁਝ ਸ਼ੱਕੀ ਸੰਕੇਤ ਮਿਲੇ ਹਨ। ਭਰੋਸਾ ਕਰਨ ਤੋਂ ਪਹਿਲਾਂ ਜਾਂਚ ਕਰੋ।",
            "low": "ਇਸ ਜਾਂਚ ਵਿੱਚ ਕੁਝ ਆਮ ਖਤਰੇ ਦੇ ਸੰਕੇਤ ਨਹੀਂ ਮਿਲੇ। ਇਹ ਪੂਰੀ ਸੁਰੱਖਿਆ ਦੀ ਗਾਰੰਟੀ ਨਹੀਂ ਹੈ।",
        }[result_level(score)]
    return {
        "high": "Multiple strong risk indicators were found. Verify independently before proceeding.",
        "suspicious": "Some warning signs were found. Check independently before trusting this content.",
        "low": "Few common warning signs were detected by these checks. This is not a guarantee of safety.",
    }[result_level(score)]

def make_report(kind: str, score: int, findings: list[dict], language: str, details: dict | None = None) -> dict:
    score = max(0, min(100, score))
    return {
        "kind": kind,
        "score": score,
        "level": result_level(score),
        "summary": explain(score, findings, language),
        "findings": findings,
        "details": details or {},
        "checked_by": "SCAMSHIELD local rules (MVP)",
        "limitations": "Heuristic analysis only. No external reputation lookup is performed in this MVP.",
    }

def normalize_url(value: str) -> str:
    value = value.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value
    return value

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SCAMSHIELD API", "version": "0.1.0"}

@app.post("/api/analyze/url")
def analyze_url(payload: UrlRequest):
    raw = payload.url.strip()
    candidate = normalize_url(raw)
    findings: list[dict] = []
    score = 0
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        if parsed.scheme not in {"http", "https"} or not hostname:
            raise ValueError("Invalid URL")
        host = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if parsed.username or parsed.password:
            findings.append({"severity": "high", "title": "Credentials embedded in URL", "detail": "The URL contains user-info before the host, a pattern sometimes used to disguise the real destination.", "points": 30})
            score += 30
        try:
            ipaddress.ip_address(host)
            findings.append({"severity": "high", "title": "IP-address destination", "detail": "The destination uses a raw IP address instead of a recognizable domain.", "points": 25})
            score += 25
        except ValueError:
            pass
        if host in SHORTENERS:
            findings.append({"severity": "medium", "title": "URL shortener", "detail": "The final destination is hidden behind a URL-shortening service.", "points": 18})
            score += 18
        labels = host.split(".")
        if len(labels) >= 5:
            findings.append({"severity": "medium", "title": "Unusually deep subdomain", "detail": "The hostname contains many subdomain levels. Check the registered domain carefully.", "points": 12})
            score += 12
        if host.startswith("xn--") or ".xn--" in host:
            findings.append({"severity": "medium", "title": "Internationalized domain", "detail": "The domain uses punycode. This is not automatically malicious, but lookalike characters can be abused.", "points": 12})
            score += 12
        if parsed.scheme == "http":
            findings.append({"severity": "low", "title": "Connection is not encrypted", "detail": "The URL uses HTTP rather than HTTPS. This does not prove fraud, but information may not be encrypted in transit.", "points": 8})
            score += 8
        full_text = (host + parsed.path + parsed.query).lower()
        terms = sorted(term for term in SUSPICIOUS_URL_TERMS if term in full_text)
        if terms:
            findings.append({"severity": "medium", "title": "Urgency or account-related wording", "detail": "URL contains terms often seen in credential-harvesting lures: " + ", ".join(terms), "points": min(24, 8 + 4 * len(terms))})
            score += min(24, 8 + 4 * len(terms))
        brand_hits = [brand for brand in BRANDS if brand in host and not host.endswith(brand + ".com") and host != brand + ".com"]
        if brand_hits:
            findings.append({"severity": "medium", "title": "Possible brand impersonation", "detail": "A known brand name appears inside a different hostname: " + ", ".join(brand_hits), "points": 20})
            score += 20
        if not findings:
            findings.append({"severity": "info", "title": "No obvious URL pattern detected", "detail": "This local heuristic check did not identify common warning patterns. It does not verify the website's reputation or content.", "points": 0})
        return make_report("url", score, findings, payload.language, {"submitted_url": raw, "normalized_url": candidate, "hostname": host, "scheme": parsed.scheme})
    except Exception:
        raise HTTPException(status_code=400, detail="Please enter a valid web URL, such as https://example.com.")

@app.post("/api/analyze/message")
def analyze_message(payload: TextRequest):
    text = payload.text.strip()
    findings = []
    score = 0
    for pattern, title, points in MESSAGE_RULES:
        if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
            findings.append({"severity": "high" if points >= 24 else "medium", "title": title, "detail": "This wording is commonly associated with social-engineering attempts. Confirm the request through an official channel.", "points": points})
            score += points
    if re.search(r"https?://|www\.", text, re.IGNORECASE):
        findings.append({"severity": "medium", "title": "Message contains a web link", "detail": "Treat unexpected links cautiously and inspect the destination before opening.", "points": 10})
        score += 10
    if re.search(r"\b(immediately|within 24 hours|last chance|act now|today only)\b", text, re.IGNORECASE):
        findings.append({"severity": "medium", "title": "Time-pressure language", "detail": "Scam messages often try to prevent careful verification.", "points": 12})
        score += 12
    if not findings:
        findings.append({"severity": "info", "title": "No common scam wording detected", "detail": "Language-based rules found no common warning patterns. Context and sender authenticity have not been verified.", "points": 0})
    return make_report("message", score, findings, payload.language, {"character_count": len(text)})

@app.post("/api/analyze/identifier")
def analyze_identifier(payload: TextRequest):
    value = payload.text.strip()
    findings = []
    score = 0
    compact = re.sub(r"[\s-]", "", value)
    if re.fullmatch(r"[6-9]\d{9}", compact):
        findings.append({"severity": "info", "title": "Indian mobile number format", "detail": "The number matches a common Indian mobile-number format. This does not identify its owner or establish whether it has been reported for fraud.", "points": 0})
    elif re.fullmatch(r"[\w.-]+@[\w.-]+", compact):
        findings.append({"severity": "info", "title": "UPI-style identifier format", "detail": "This resembles a UPI ID. No bank or fraud-report database was queried.", "points": 0})
    else:
        findings.append({"severity": "low", "title": "Identifier format not recognized", "detail": "Enter a 10-digit Indian mobile number or a UPI ID such as name@bank.", "points": 0})
    return make_report("identifier", score, findings, payload.language, {"submitted_identifier": value, "reputation_checked": False})

@app.post("/api/analyze/file")
async def analyze_file(file: UploadFile = File(...), language: str = "en"):
    data = await file.read(10 * 1024 * 1024 + 1)
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds the 10 MB MVP limit.")
    if not data:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")
    digest = hashlib.sha256(data).hexdigest()
    findings = []
    score = 0
    details = {"filename": PurePosixPath(file.filename or "uploaded-file").name, "size_bytes": len(data), "sha256": digest, "file_type": "unknown", "apk_manifest_present": False}
    if data[:4] == b"PK\x03\x04":
        details["file_type"] = "ZIP archive"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = set(archive.namelist())
                details["apk_manifest_present"] = "AndroidManifest.xml" in names
                details["apk_signature_files_present"] = any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in names)
                if details["apk_manifest_present"]:
                    details["file_type"] = "APK-like ZIP archive"
                    findings.append({"severity": "info", "title": "Android manifest found", "detail": "The archive contains AndroidManifest.xml. This MVP does not yet decode binary manifest permissions or validate the signing certificate.", "points": 0})
                else:
                    findings.append({"severity": "info", "title": "ZIP archive detected", "detail": "This file is a ZIP archive but an Android manifest was not found.", "points": 0})
        except zipfile.BadZipFile:
            findings.append({"severity": "medium", "title": "Malformed archive", "detail": "The file starts with a ZIP signature but could not be read as a valid archive.", "points": 15})
            score += 15
    else:
        findings.append({"severity": "info", "title": "File fingerprint created", "detail": "A SHA-256 fingerprint was calculated. No malware signature or reputation database was queried.", "points": 0})
    if not findings:
        findings.append({"severity": "info", "title": "Basic file inspection complete", "detail": "Only file metadata and archive structure were inspected.", "points": 0})
    return make_report("file", score, findings, language, details)

app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")
