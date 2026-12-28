from pathlib import Path
from collections import defaultdict, deque
import os
import threading
import time
from typing import Literal

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .analyzer import analyze_email, analyze_identifier, analyze_message, analyze_url
from .ai_analyzer import AIAnalysisError, ai_is_configured, analyze_with_ai, get_ai_model
from .file_scanner import MAX_FILE_BYTES, analyze_file_bytes
from .threat_intel import apply_reputation, check_virustotal_file_hash

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend"

app = FastAPI(
    title="SCAMSHIELD API",
    version="1.1.0",
    description="Explainable scam-signal analysis for links, messages, emails, identifiers and files.",
)
app.mount("/assets", StaticFiles(directory=FRONTEND), name="assets")


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class MessageRequest(BaseModel):
    message: str = Field(min_length=1, max_length=5000)
    language: str = "en"


class EmailRequest(BaseModel):
    sender: str = Field(default="", max_length=320)
    reply_to: str = Field(default="", max_length=320)
    subject: str = Field(default="", max_length=500)
    body: str = Field(default="", max_length=10000)
    authentication_results: str = Field(default="", max_length=2000)
    language: str = "en"


class IdentifierRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=128)


class AIAnalysisRequest(BaseModel):
    kind: Literal["url", "message", "email"]
    content: str = Field(min_length=1, max_length=12000)
    language: Literal["en", "hi", "pa"] = "en"


_ai_request_times: dict[str, deque[float]] = defaultdict(deque)
_ai_rate_lock = threading.Lock()


def _enforce_ai_rate_limit(client_ip: str) -> None:
    """Small per-process safety cap; production deployments need shared rate limiting."""
    try:
        limit = int(os.getenv("AI_RATE_LIMIT_PER_MINUTE", "5"))
    except ValueError:
        limit = 5
    limit = max(1, min(limit, 60))
    now = time.monotonic()
    with _ai_rate_lock:
        calls = _ai_request_times[client_ip]
        while calls and now - calls[0] >= 60:
            calls.popleft()
        if len(calls) >= limit:
            raise HTTPException(status_code=429, detail="AI review limit reached. Please wait one minute.")
        calls.append(now)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SCAMSHIELD", "version": "1.1.0"}


@app.get("/api/ai/status")
def ai_status():
    configured = ai_is_configured()
    return {
        "enabled": configured,
        "provider": "OpenAI",
        "model": get_ai_model() if configured else None,
        "message": "AI review is ready." if configured else "AI review is optional. Configure OPENAI_API_KEY on the server to enable it.",
    }


@app.post("/api/analyze/ai")
def check_with_ai(payload: AIAnalysisRequest, request: Request):
    if not ai_is_configured():
        raise HTTPException(status_code=503, detail="AI review is not configured. Add OPENAI_API_KEY on the server.")
    client_ip = request.client.host if request.client else "unknown"
    _enforce_ai_rate_limit(client_ip)
    try:
        if payload.kind == "url":
            if len(payload.content.strip()) > 2048:
                raise ValueError("Enter a URL of up to 2048 characters.")
            baseline = analyze_url(payload.content)
        else:
            # The local phrase scanner has a 5,000-character cap. The AI review
            # may accept longer pasted emails, while the baseline uses a bounded prefix.
            baseline = analyze_message(payload.content[:5000], payload.language)
        ai_result = analyze_with_ai(payload.kind, payload.content, payload.language, baseline)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AIAnalysisError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    # A second opinion can raise the displayed risk, but it can never downgrade
    # a high-risk result from the local rules engine.
    risk_order = {"low": 0, "suspicious": 1, "high": 2}
    # Only let the AI raise risk when at least one quoted indicator was verified
    # against the exact submitted content by ai_analyzer.
    effective_ai_verdict = ai_result["verdict"] if ai_result["indicators"] else "low"
    final_risk = max((baseline["risk"], effective_ai_verdict), key=lambda item: risk_order[item])
    score_floor = {"low": 0, "suspicious": 30, "high": 60}
    findings = ["Local baseline: " + item for item in baseline.get("findings", [])[:6]]
    for item in ai_result["indicators"]:
        findings.append(
            item["severity"].upper() + " · " + item["category"].replace("_", " ") +
            ": " + (item["evidence"] or "No direct excerpt supplied") +
            " — " + item["explanation"]
        )
    if not ai_result["indicators"]:
        findings.append("The AI reviewer returned no evidence excerpt that could be verified against the submitted content; its risk label was not used to raise the combined risk.")
    for action in ai_result["recommended_actions"]:
        findings.append("Recommended action: " + action)
    titles = {
        "high": "AI review found high-risk indicators",
        "suspicious": "AI review recommends caution",
        "low": "AI review found no strong indicators",
    }
    return {
        "kind": "ai",
        "risk": final_risk,
        "score": max(int(baseline.get("score", 0)), score_floor[final_risk]),
        "title": titles[final_risk],
        "summary": ai_result["summary"] + " AI output is advisory and does not prove that content is safe or fraudulent.",
        "findings": findings[:20],
        "details": {
            "provider": ai_result["provider"],
            "model": ai_result["model"],
            "ai_verdict": ai_result["verdict"],
            "effective_ai_verdict": effective_ai_verdict,
            "confidence": ai_result["confidence"],
            "categories": ai_result["categories"],
            "baseline_risk": baseline["risk"],
        },
        "ai_analysis": ai_result,
        "notice": "Submitted content was sent to the configured AI provider only because the user requested this review.",
    }


@app.post("/api/analyze/url")
def check_url(payload: URLRequest):
    try:
        return apply_reputation(analyze_url(payload.url), payload.url.strip())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/analyze/message")
def check_message(payload: MessageRequest):
    try:
        return analyze_message(payload.message, payload.language)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/analyze/email")
def check_email(payload: EmailRequest):
    try:
        return analyze_email(
            payload.sender, payload.reply_to, payload.subject, payload.body,
            payload.authentication_results, payload.language,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/analyze/identifier")
def check_identifier(payload: IdentifierRequest):
    try:
        return analyze_identifier(payload.identifier)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/analyze/file")
async def check_file(file: UploadFile = File(...)):
    try:
        data = await file.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise HTTPException(status_code=413, detail="File exceeds the 10 MB limit.")
        report = analyze_file_bytes(data, file.filename or "uploaded-file", file.content_type or "")
        reputation = check_virustotal_file_hash(report["sha256"])
        report["reputation"] = reputation
        if reputation["status"] == "malicious":
            report.update(
                risk="high", score=100, title="VirusTotal reports malicious detections",
                summary="VirusTotal has existing malicious detections for this file hash. Do not run the file.",
            )
            report["findings"].insert(
                0, "VirusTotal reports " + str(reputation["stats"].get("malicious", 0)) +
                " malicious vendor detection(s) for this SHA-256 hash."
            )
        elif reputation["status"] == "suspicious":
            report["score"] = max(report["score"], 50)
            report["risk"] = "suspicious" if report["risk"] != "high" else "high"
            report["title"] = "VirusTotal reports suspicious detections"
            report["findings"].insert(
                0, "VirusTotal reports " + str(reputation["stats"].get("suspicious", 0)) +
                " suspicious vendor detection(s) for this file hash."
            )
        elif reputation["status"] == "not_found":
            report["findings"].append("VirusTotal has no existing report for this hash. SCAMSHIELD did not upload the file.")
        elif reputation["status"] == "no_match":
            report["findings"].append("VirusTotal returned no malicious or suspicious detections for this hash. This is not a safety guarantee.")
        elif reputation["status"] == "unavailable":
            report["findings"].append("VirusTotal lookup was unavailable; static inspection results are shown.")
        else:
            report["findings"].append("VirusTotal is not configured; only local static checks were performed.")
        return report
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    finally:
        await file.close()


@app.get("/")
def home():
    return FileResponse(FRONTEND / "index.html")
