from pathlib import Path
from fastapi import FastAPI,HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,Field
from .analyzer import analyze_message,analyze_url
from .threat_intel import apply_reputation
ROOT=Path(__file__).resolve().parents[2]
FRONTEND=ROOT/"frontend"
app=FastAPI(title="SCAMSHIELD API",version="0.2.0",description="Explainable scam-signal analysis with optional URL threat intelligence.")
app.mount("/assets",StaticFiles(directory=FRONTEND),name="assets")
class URLRequest(BaseModel):
    url:str=Field(min_length=1,max_length=2048)
class MessageRequest(BaseModel):
    message:str=Field(min_length=1,max_length=5000)
@app.get("/api/health")
def health(): return {"status":"ok","service":"SCAMSHIELD","version":"0.2.0"}
@app.post("/api/analyze/url")
def check_url(payload:URLRequest):
    try:
        result=analyze_url(payload.url)
        return apply_reputation(result,result["checked_value"])
    except ValueError as exc: raise HTTPException(status_code=422,detail=str(exc)) from exc
@app.post("/api/analyze/message")
def check_message(payload:MessageRequest):
    try: return analyze_message(payload.message)
    except ValueError as exc: raise HTTPException(status_code=422,detail=str(exc)) from exc
@app.get("/")
def home(): return FileResponse(FRONTEND/"index.html")
