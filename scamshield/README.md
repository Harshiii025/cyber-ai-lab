# SCAMSHIELD

**Detect the scam before it detects you.**

SCAMSHIELD is a privacy-conscious web application that checks common scam indicators across links, QR codes, messages, emails, identifiers and uploaded files. It returns explainable findings rather than a simple unexplained verdict.

## Current capabilities

| Module | What it does | Important limit |
|---|---|---|
| URL scanner | Explainable URL heuristics plus optional Google Safe Browsing and VirusTotal reputation lookups | Does not visit or crawl the submitted website |
| QR scanner | Decodes QR images in the browser and checks URL destinations; recognises UPI payment QR instructions | A payment QR is not automatically fraudulent; verify payee and amount in your payment app |
| Message scanner | Checks English, Hindi and Punjabi messages for social-engineering signals | Rules-based; does not authenticate the sender |
| Email scanner | Checks sender/Reply-To domain mismatch, supplied SPF/DKIM/DMARC results, brand display-name mismatch and message text | Uses fields pasted by the user; does not verify original mail headers with a provider |
| Image text scanner | Uses browser-side Tesseract.js OCR, then analyses extracted text as a message | OCR requires an internet connection to load the library/language data; review OCR output |
| File scanner | Calculates SHA-256, identifies basic file signatures, checks ZIP/APK-like archive structure and optionally looks up the hash in VirusTotal | Does not execute files, unpack content to disk, or upload file bytes to VirusTotal |
| Identifier checker | Recognises Indian mobile-number and UPI-like formats, masking the value in the response | Does not identify owners or query a fraud-report database |

## Technology

- Frontend: HTML, CSS and vanilla JavaScript.
- Backend: Python and FastAPI.
- QR: jsQR (browser-side).
- Image OCR: Tesseract.js (browser-side).
- Validation: Pydantic.
- Threat intelligence: Google Safe Browsing and VirusTotal, optional.
- File analysis: Python standard library (hashlib, zipfile).
- Tests: pytest and FastAPI TestClient.

## Requirements

- Python 3.10 or newer.
- Internet connection only for optional reputation lookups and loading browser OCR assets.
- API keys are optional. Without them, local checks still work.

## Run locally

Run these commands from the scamshield directory.

Windows PowerShell:

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    pip install -r requirements.txt
    uvicorn backend.app.main:app --reload

macOS / Linux:

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    pip install -r requirements.txt
    uvicorn backend.app.main:app --reload

Open http://127.0.0.1:8000. API documentation is available at http://127.0.0.1:8000/docs.

## Optional threat-intelligence keys

Copy .env.example to .env for reference, then set the variables in your shell. The app does not automatically load .env; this avoids silently reading secrets from files.

Windows PowerShell:

    $env:SAFE_BROWSING_API_KEY="your-google-key"
    $env:VIRUSTOTAL_API_KEY="your-virustotal-key"
    uvicorn backend.app.main:app --reload

macOS / Linux:

    export SAFE_BROWSING_API_KEY="your-google-key"
    export VIRUSTOTAL_API_KEY="your-virustotal-key"
    uvicorn backend.app.main:app --reload

Provider behaviour:
- Google Safe Browsing receives the URL for a threat-list check.
- VirusTotal URL integration looks up an existing URL report; it does not submit a new URL for scanning.
- VirusTotal file integration sends only the SHA-256 hash to look up an existing report. File bytes are not uploaded.
- A provider may retain query metadata under its own terms. Do not submit confidential or private URLs.
- Rate limits, unavailable providers and missing reports are shown as such; none are treated as proof of safety.

## Test

From the scamshield directory:

    pytest -q

## API endpoints

- GET /api/health
- POST /api/analyze/url — JSON: {"url":"https://example.com"}
- POST /api/analyze/message — JSON: {"message":"...","language":"en"}
- POST /api/analyze/email — JSON: sender, reply_to, subject, body, authentication_results, language
- POST /api/analyze/identifier — JSON: {"identifier":"9876543210"}
- POST /api/analyze/file — multipart form field: file (10 MB maximum)

Image OCR runs in the browser, then submits extracted text to the message endpoint. QR decoding also runs in the browser.

## Risk interpretation and limitations

- **High:** several strong signals or a known threat-intelligence match.
- **Suspicious:** one or more warning indicators need manual verification.
- **Low:** this check did not find strong warning indicators; it does not mean safe.

The current detection engine is explainable, rule-based analysis plus optional threat-intelligence lookups. It is **not a trained machine-learning model**, and it is not a replacement for antivirus, email authentication, browser protection or professional incident response. Risk scores are heuristic prioritisation aids, not calibrated probabilities.

## Privacy and safe use

- Do not submit OTPs, passwords, payment PINs, bank details or other secrets.
- Message and email content is analysed in memory and is not stored by this MVP.
- QR decoding and image OCR occur in the browser; OCR text is sent to the local SCAMSHIELD API only when you press analyse.
- File bytes are processed by the local API and are not uploaded to VirusTotal. Only the SHA-256 hash is sent for optional reputation lookup.
- Uploaded files are never executed. Archive entries are inspected without extracting them.
- Do not use this project to test links or files you do not have permission to inspect.
