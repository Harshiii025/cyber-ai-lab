from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .analyzer import analyze_email, analyze_identifier, analyze_message, analyze_url
from .file_scanner import MAX_FILE_BYTES, analyze_file_bytes
from .threat_intel import apply_reputation, check_virustotal_file_hash

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend"

app = FastAPI(
    title="SCAMSHIELD API",
    version="1.0.0",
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


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SCAMSHIELD", "version": "1.0.0"}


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
