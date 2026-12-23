# SCAMSHIELD

**Detect the scam before it detects you.**

SCAMSHIELD is a multilingual web app that helps people inspect suspicious QR codes, URLs and messages before interacting with them.

## Features
- Browser-side QR decoding and destination inspection.
- Explainable URL heuristics for deceptive URL structures, raw IPs, punycode, shorteners, suspicious terms and insecure transport.
- Optional Google Safe Browsing URL reputation lookup.
- Scam-message rules for OTP theft, urgency, fake KYC/account blocks, prize bait, suspicious links, payment requests and UPI collect/PIN tricks.
- English, Hindi and Punjabi interface.

## Run locally
Requires Python 3.10+.

    cd scamshield
    python -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt
    uvicorn backend.app.main:app --reload

Open http://127.0.0.1:8000

## Optional threat intelligence
Create a Google Safe Browsing API key and set it as an environment variable. Never commit the key.

Windows PowerShell:
    $env:SAFE_BROWSING_API_KEY="your-key"
    uvicorn backend.app.main:app --reload

macOS / Linux:
    export SAFE_BROWSING_API_KEY="your-key"
    uvicorn backend.app.main:app --reload

When configured, the submitted URL is sent to Google Safe Browsing for a reputation lookup. If the provider is unavailable, SCAMSHIELD keeps the local result and labels the lookup unavailable. Without a key, only local checks run.

## Risk interpretation
- **High:** strong warning signals or a known threat match.
- **Suspicious:** one or more warning signals need manual verification.
- **Low:** no warning signals found by enabled checks; it does not mean safe.

A clean reputation lookup is not a guarantee. New, targeted or unreported scams may not appear in threat feeds. Message analysis cannot authenticate a sender or verify a payment.

## Privacy and safety
SCAMSHIELD never opens or fetches the submitted destination. The optional reputation lookup sends the submitted URL to Google when configured. Message text is processed by the local API and is not persisted by this application. QR decoding happens in the browser. Do not submit passwords, OTPs, bank details or other secrets.

## Tests
From the scamshield directory, run: pytest -q

## Roadmap
- Optional VirusTotal adapter with explicit disclosure and rate-limit handling.
- Expand Hindi and Punjabi scam-language coverage with a reviewed test corpus.
- Add rate limiting, request-size controls and deployment hardening.
- Add QR image dimension/size validation and accessibility tests.
