# PhishGuard — AI Phishing Message Detection and Analysis System

A student-friendly Python + Streamlit project that analyzes pasted emails, SMS messages, WhatsApp messages, and other text for phishing and social-engineering signals.

## Features

- AI-assisted message analysis through the Gemini API.
- Risk level and 0–100 risk score.
- Evidence-based indicators and safety recommendations.
- URL extraction from message text.
- Optional VirusTotal URL reputation lookup.
- Local rule-based fallback if no Gemini API key is configured.
- Does not open suspicious links.
- Does not automatically submit unknown URLs to VirusTotal.

## Requirements

- Python 3.10 or newer
- Internet connection for API-backed features
- Gemini API key (recommended)
- VirusTotal API key (optional)

## Setup on Windows

1. Extract the ZIP file.
2. Open the extracted `phishguard_project` folder.
3. In File Explorer, click the address bar, type `cmd`, and press Enter.
4. Create and activate a virtual environment:

```bash
py -m venv .venv
.venv\Scripts\activate
```

5. Install dependencies:

```bash
python -m pip install -r requirements.txt
```

6. Create your local environment file:

```bash
copy .env.example .env
```

7. Open `.env` in Notepad and paste your API keys after the `=` signs. Do not share this file or upload it to GitHub.

8. Start the app:

```bash
streamlit run app.py
```

Streamlit will show a local address, normally `http://localhost:8501`. Open it in your browser.

## Setup on macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`, add your API keys, then run:

```bash
streamlit run app.py
```

## API keys — what to use and where

### 1. Gemini API — main AI engine (recommended / required for AI analysis)

- Create a key at: https://aistudio.google.com/app/apikey
- Put it in `.env` as `GEMINI_API_KEY=your_key_here`.
- The app calls Gemini from `analyzer.py`, inside `analyze_message()`.
- Gemini examines context, urgency, threats, requests for credentials, impersonation, and other social-engineering techniques, then returns structured JSON.
- The model defaults to `gemini-2.5-flash`. Change `GEMINI_MODEL` in `.env` if your account has access to a different supported model.

Without this key, the app still works using local heuristic rules, but it will not perform generative AI analysis.

### 2. VirusTotal API — optional URL reputation lookup

- Create a VirusTotal Community account and find the API key in your profile: https://www.virustotal.com/gui/my-apikey
- Put it in `.env` as `VIRUSTOTAL_API_KEY=your_key_here`.
- The app calls VirusTotal from `url_checker.py`, via `check_virustotal_url()`.
- It checks existing URL reports and displays vendor detection counts.
- This project deliberately does **not** submit unknown URLs for scanning. VirusTotal says submitted or queried indicators are added to its dataset and may be accessible to its community. Never check private or personal URLs.
- The public API is limited to 4 requests per minute and 500 per day, and is not for commercial products/services. It is suitable only for a small academic demonstration within its terms.

If no VirusTotal key is supplied, URL extraction and basic local URL checks still work; VirusTotal reputation will be shown as not configured.

## Where the important code lives

| File | Purpose |
|---|---|
| `app.py` | Streamlit interface, input, results and display |
| `analyzer.py` | Gemini prompt, structured response, fallback rules, URL extraction |
| `url_checker.py` | Optional VirusTotal URL report lookup |
| `.env.example` | Template for API keys |
| `requirements.txt` | Python dependencies |

## Suggested demo

1. Select “Suspicious bank SMS” and analyze it.
2. Select “Prize scam” and analyze it.
3. Select “Ordinary message” and analyze it.
4. Paste a sample message containing a public test URL, if appropriate, to demonstrate URL extraction and the optional VirusTotal lookup.
5. Explain the difference between AI semantic analysis and threat-intelligence URL reputation.

## Important limitations

- A risk score is an estimate, not a probability and not a guarantee.
- A low-risk result does not prove a message is safe.
- AI can make mistakes or be manipulated by text; the prompt treats message content as untrusted input.
- VirusTotal may have no report for a URL. “Not found” does not mean safe.
- Do not paste passwords, OTPs, private account links, personal information, or confidential messages into third-party AI or threat-intelligence services without permission.
- Never click a suspicious link to test it.

## Academic explanation

PhishGuard uses two complementary approaches:

1. **Natural-language analysis:** a pretrained Gemini model evaluates the meaning and persuasion techniques in a message.
2. **Threat-intelligence lookup:** VirusTotal can provide an existing reputation report for extracted URLs.

The application combines readable evidence and recommendations so the user can understand why a message deserves caution. It does not train a new model or claim to replace professional security products.
