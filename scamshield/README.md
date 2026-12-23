# SCAMSHIELD

**Detect the scam before it detects you.**

SCAMSHIELD is a multilingual web app that helps people inspect suspicious QR codes, URLs and messages before interacting with them.

## MVP features
- Decode QR images in the browser and inspect the decoded destination.
- Analyse URLs with transparent, explainable heuristic checks.
- Analyse SMS / WhatsApp-style messages for common scam indicators.
- English, Hindi and Punjabi interface copy.
- FastAPI backend with a small, testable detection module.

## Project structure
```
scamshield/
├── backend/
│   ├── app/
│   │   ├── analyzer.py
│   │   └── main.py
│   └── tests/
├── frontend/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── .env.example
├── .gitignore
└── requirements.txt
```

## Run locally
Requires Python 3.10+.

```bash
cd scamshield
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate
pip install -r requirements.txt
uvicorn backend.app.main:app --reload
```

Open http://127.0.0.1:8000

## Detection limitations
This MVP uses local heuristics only. It does not contact suspicious URLs, verify the identity of a sender, or guarantee that a link is safe. A low-risk result means only that these checks did not find known warning signs. Threat-intelligence integrations can be added later using server-side API keys.

## Privacy
Message and URL text is processed by the local API and is not stored by this application. QR decoding happens in the browser. Do not submit passwords, OTPs, bank details or other secrets.

## Roadmap
1. Add trusted URL reputation providers.
2. Add optional AI-generated explanations with strict data minimisation.
3. Add rate limiting, deployment hardening and accessibility testing.
4. Expand detection rules with a documented test corpus.
