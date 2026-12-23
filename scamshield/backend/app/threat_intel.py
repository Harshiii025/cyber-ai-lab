"""Optional Google Safe Browsing URL reputation lookup. Never visits the submitted URL."""
from __future__ import annotations
import os
import httpx

ENDPOINT="https://safebrowsing.googleapis.com/v4/threatMatches:find"

def check_url_reputation(url:str)->dict:
    key=os.getenv("SAFE_BROWSING_API_KEY","").strip()
    result={"provider":"Google Safe Browsing","status":"not_configured","matches":[]}
    if not key: return result
    payload={"client":{"clientId":"scamshield","clientVersion":"0.2.0"},"threatInfo":{"threatTypes":["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"],"platformTypes":["ANY_PLATFORM"],"threatEntryTypes":["URL"],"threatEntries":[{"url":url}]}}
    try:
        response=httpx.post(ENDPOINT,params={"key":key},json=payload,timeout=httpx.Timeout(4.0,connect=2.0))
        response.raise_for_status(); matches=response.json().get("matches",[])
        if matches:
            result["status"]="malicious"
            result["matches"]=[{"threat_type":m.get("threatType","UNKNOWN"),"platform":m.get("platformType","UNKNOWN")} for m in matches[:5]]
        else: result["status"]="no_match"
    except (httpx.HTTPError,ValueError,TypeError):
        result["status"]="unavailable"
    return result

def apply_reputation(result:dict,url:str)->dict:
    rep=check_url_reputation(url); result["reputation"]=rep
    if rep["status"]=="malicious":
        result.update(score=100,risk="high",title="Known malicious destination reported",summary="A threat-intelligence provider reported this URL. Do not open it.")
        result["findings"].insert(0,"Google Safe Browsing reports this URL as a known threat: "+", ".join(x["threat_type"] for x in rep["matches"])+".")
    elif rep["status"]=="no_match":
        result["findings"].append("Google Safe Browsing returned no known-threat match. This is not a guarantee that the URL is safe.")
    elif rep["status"]=="unavailable":
        result["findings"].append("Threat-intelligence lookup was unavailable; the local heuristic result is shown instead.")
    else:
        result["findings"].append("Threat-intelligence lookup is not configured; only local heuristic checks were used.")
    return result
