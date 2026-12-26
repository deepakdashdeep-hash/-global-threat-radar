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
