# GTR — Global Threat Radar MVP 1.0

## Run on Mac
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```
Open the local URL printed by Streamlit, usually http://localhost:8501.

## Optional API keys
Put your own keys in `.env` locally:
```
ABUSEIPDB_API_KEY=your_key
VIRUSTOTAL_API_KEY=your_key
```
Never commit `.env` or expose keys in frontend code.

## Deploy to Streamlit Community Cloud
1. Create a GitHub repository.
2. Upload the contents of this folder to its root.
3. Go to https://share.streamlit.io/ and connect GitHub.
4. Select your repository, branch and `app.py`.
5. Add optional keys in app Secrets:
```
ABUSEIPDB_API_KEY = "your_key"
VIRUSTOTAL_API_KEY = "your_key"
```
6. Deploy; the host creates your public URL.

## Integrations
URLhaus, ThreatFox, optional AbuseIPDB and optional VirusTotal.
Check provider API terms, rate limits, attribution and commercial permissions before charging customers.

## Limitations
No match is not proof of safety. Risk scores are preliminary triage, not probabilities. This MVP has no user accounts, billing, persistent case database, monitoring, live threat map or mobile apps. It does not execute files or perform active scanning. Security, privacy and legal reviews are required before commercial use.


## Security status — development prototype

This is a public Streamlit application. The current MVP does not enforce user sign-in,
organisation-level access control, or a persistent global request limit. Anyone who can
reach the public app can submit lookups and consume provider API quotas. Do not treat it
as production-ready or use it for confidential investigations.

Current safeguards:
- API keys are read from Streamlit Secrets or environment variables, not embedded in the UI.
- `.env` and `.streamlit/secrets.toml` are excluded by `.gitignore`.
- Uploaded files are limited to 20 MB, hashed in memory and not executed by this application.
- The file-hash workflow sends hashes, not file contents, to hash-reputation providers.
- User-supplied values in custom HTML metric cards are escaped before display.

Before a public commercial launch:
- Add authenticated users and role-based access.
- Add a persistent shared rate limiter and abuse monitoring.
- Review upload, retention and privacy controls.
- Run a professional security assessment and dependency audit.
- Rotate any credential immediately if it may have entered Git history or been exposed.

A public GitHub repository does not grant visitors write access to the deployed application,
but it does expose the application source code for inspection. Never place secrets in source files.
