# SCAMSHIELD

**Detect the scam before it detects you.**

SCAMSHIELD helps inspect suspicious QR codes, URLs and messages before interacting with them.

## Features
- Browser-side QR decoding and destination inspection.
- Explainable URL heuristics and optional Google Safe Browsing reputation lookup.
- Scam-message pattern checks in English, Hindi and Punjabi.
- Detection of possible UPI IDs and Indian mobile-number patterns in messages, shown masked.
- UPI identifiers and phone numbers are informational indicators only; they are not checked against a fraud-report database and do not prove fraud.
- Risk reports explain signals and limitations.

## Run locally
Requires Python 3.10+.

    cd scamshield
    python -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt
    uvicorn backend.app.main:app --reload

Open http://127.0.0.1:8000

## Optional Google Safe Browsing
Set SAFE_BROWSING_API_KEY in your environment. Never commit API keys.
Windows PowerShell:
    $env:SAFE_BROWSING_API_KEY="your-key"
    uvicorn backend.app.main:app --reload

The submitted URL is sent to Google for reputation lookup only when configured. SCAMSHIELD never visits the submitted URL. A no-match result is not a safety guarantee.

## Risk interpretation
- **High:** strong warning signals or a known threat match.
- **Suspicious:** warning signals need manual verification.
- **Low:** no warning signs found by enabled checks; it does not mean safe.

## Privacy
Message text is processed in memory and not persisted by this app. Phone numbers and possible UPI IDs are masked in the response. Do not submit OTPs, passwords, bank details or other secrets. QR decoding occurs in the browser.

## Tests
From this directory run: pytest -q
