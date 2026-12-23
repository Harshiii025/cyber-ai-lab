# SCAMSHIELD

**Detect the scam before it detects you.**

SCAMSHIELD helps inspect suspicious QR codes, URLs and messages before interacting with them.

## Features
- Browser-side QR decoding and destination inspection.
- Explainable URL heuristics and optional Google Safe Browsing and VirusTotal reputation lookups.
- VirusTotal checks only for an existing URL analysis; SCAMSHIELD does not submit URLs for scanning.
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

## Optional threat-intelligence providers
Set either or both API keys in your environment. Never commit API keys.

Windows PowerShell:
    $env:SAFE_BROWSING_API_KEY="your-google-key"
    $env:VIRUSTOTAL_API_KEY="your-virustotal-key"
    uvicorn backend.app.main:app --reload

- Google Safe Browsing checks the submitted URL against its threat list.
- VirusTotal looks up an existing URL report using its URL identifier. This integration does not upload or submit a new URL for scanning.
- When enabled, the URL is shared with the selected third-party provider for reputation lookup. Do not check private or confidential URLs.
- A no-match or not-found result is not a safety guarantee. Free API plans have usage limits.

## Risk interpretation
- **High:** strong warning signals or a known malicious match.
- **Suspicious:** warning signals need manual verification.
- **Low:** no warning signs found by enabled checks; it does not mean safe.

## Privacy
Message text is processed in memory and not persisted by this app. Phone numbers and possible UPI IDs are masked in the response. Do not submit OTPs, passwords, bank details or other secrets. QR decoding occurs in the browser.

## Tests
From this directory run: pytest -q
