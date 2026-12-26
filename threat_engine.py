import os, re, ipaddress, requests, base64

TIMEOUT = 15
HEAD = {"User-Agent": "GlobalThreatRadar/1.1 defensive-threat-intelligence"}

def get_secret(name):
    """Read Streamlit Cloud secrets first, then local environment variables."""
    try:
        import streamlit as st
        value = st.secrets.get(name)
        if value:
            return str(value)
    except Exception:
        pass
    return os.getenv(name)

def classify(value):
    value = value.strip()
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value):
        return "hash"
    if value.lower().startswith(("http://", "https://")):
        return "url"
    if "." in value and " " not in value:
        return "domain"
    return "unknown"

def clean_error(exc):
    return str(exc).replace("\n", " ")[:160]

def threatfox(value):
    auth_key = get_secret("ABUSECH_AUTH_KEY")
    if not auth_key:
        return {"Source": "ThreatFox", "Result": "Not configured",
                "Details": "Add ABUSECH_AUTH_KEY in Streamlit app Secrets"}
    try:
        response = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "search_ioc", "search_term": value, "exact_match": True},
            headers={**HEAD, "Auth-Key": auth_key},
            timeout=TIMEOUT,
        )
        response.raise_for_status()
        try:
            payload = response.json()
        except ValueError:
            return {"Source": "ThreatFox", "Result": "Invalid response",
                    "Details": "Provider returned a non-JSON response."}

        # The provider response must be an object. Guard against strings/lists.
        if not isinstance(payload, dict):
            return {"Source": "ThreatFox", "Result": "Unexpected response",
                    "Details": f"Expected a JSON object; received {type(payload).__name__}."}

        rows = payload.get("data") or []
        if not isinstance(rows, list):
            return {"Source": "ThreatFox", "Result": "Unexpected response",
                    "Details": "The provider's data field was not a list."}

        rows = [row for row in rows if isinstance(row, dict)]
        if rows:
            row = rows[0]
            malware = row.get("malware_printable") or row.get("malware") or "unspecified"
            return {
                "Source": "ThreatFox",
                "Result": "Match",
                "Details": (
                    f'{row.get("threat_type", "IOC")} · malware: {malware} · '
                    f'confidence: {row.get("confidence_level", "not supplied")} · '
                    f'first seen: {row.get("first_seen", "not supplied")}'
                ),
            }

        status = payload.get("query_status", "unknown")
        if status == "no_result":
            return {"Source": "ThreatFox", "Result": "No match",
                    "Details": "No current exact IOC record returned. Older or expired records may not appear."}
        return {"Source": "ThreatFox", "Result": "No usable result",
                "Details": f"Provider query status: {str(status)[:100]}"}
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return {"Source": "ThreatFox", "Result": "Unavailable",
                "Details": f"HTTP {status}: {clean_error(exc)}"}
    except Exception as exc:
        return {"Source": "ThreatFox", "Result": "Unavailable", "Details": clean_error(exc)}

def urlhaus(value, kind):
    auth_key = get_secret("ABUSECH_AUTH_KEY")
    if not auth_key:
        return {"Source": "URLhaus", "Result": "Not configured",
                "Details": "Add ABUSECH_AUTH_KEY in Streamlit app Secrets"}
    if kind != "url":
        return {"Source": "URLhaus", "Result": "Not applicable",
                "Details": "URLhaus exact lookup expects a URL; domain-only lookups are not equivalent."}
    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": value},
            headers={**HEAD, "Auth-Key": auth_key},
            timeout=TIMEOUT,
        )
        response.raise_for_status()
        payload = response.json()
        if payload.get("query_status") == "ok":
            return {"Source": "URLhaus", "Result": "Match",
                    "Details": f'{payload.get("threat", "Threat listing")} · status: {payload.get("url_status", "unknown")} · added: {payload.get("date_added", "not supplied")}'}
        return {"Source": "URLhaus", "Result": "No match",
                "Details": "No exact URL record returned."}
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return {"Source": "URLhaus", "Result": "Unavailable", "Details": f"HTTP {status}: {clean_error(exc)}"}
    except Exception as exc:
        return {"Source": "URLhaus", "Result": "Unavailable", "Details": clean_error(exc)}

def abuseipdb(value):
    key = get_secret("ABUSEIPDB_API_KEY")
    if not key:
        return {"Source": "AbuseIPDB", "Result": "Not configured",
                "Details": "Add ABUSEIPDB_API_KEY in Streamlit app Secrets"}
    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": value, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        response.raise_for_status()
        data = response.json().get("data", {})
        reports = data.get("totalReports", 0)
        return {
            "Source": "AbuseIPDB",
            "Result": "Report found" if reports else "No reports",
            "Details": f'{reports} reports · abuse confidence: {data.get("abuseConfidenceScore", 0)}% · last reported: {data.get("lastReportedAt") or "not reported"}',
        }
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return {"Source": "AbuseIPDB", "Result": "Unavailable", "Details": f"HTTP {status}: {clean_error(exc)}"}
    except Exception as exc:
        return {"Source": "AbuseIPDB", "Result": "Unavailable", "Details": clean_error(exc)}

def virustotal(value, kind):
    key = get_secret("VIRUSTOTAL_API_KEY")
    if not key:
        return {"Source": "VirusTotal", "Result": "Not configured",
                "Details": "Optional API key not configured"}
    try:
        if kind == "hash":
            endpoint = f"https://www.virustotal.com/api/v3/files/{value}"
        elif kind == "domain":
            endpoint = f"https://www.virustotal.com/api/v3/domains/{value}"
        elif kind == "url":
            url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        else:
            return {"Source": "VirusTotal", "Result": "Not applicable",
                    "Details": "IP lookup is not enabled in this MVP"}
        response = requests.get(endpoint, headers={"x-apikey": key}, timeout=TIMEOUT)
        if response.status_code == 404:
            return {"Source": "VirusTotal", "Result": "No match", "Details": "No record returned"}
        response.raise_for_status()
        stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious, suspicious = stats.get("malicious", 0), stats.get("suspicious", 0)
        return {"Source": "VirusTotal", "Result": "Match" if malicious or suspicious else "No match",
                "Details": f"{malicious} malicious · {suspicious} suspicious · {sum(stats.values())} engines"}
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return {"Source": "VirusTotal", "Result": "Unavailable", "Details": f"HTTP {status}: {clean_error(exc)}"}
    except Exception as exc:
        return {"Source": "VirusTotal", "Result": "Unavailable", "Details": clean_error(exc)}

def investigate(value):
    kind = classify(value)
    findings, notes = [], []
    if kind == "ip":
        address = ipaddress.ip_address(value)
        if not address.is_global:
            notes.append("This is not a globally routable public IP. Public reputation results may be limited.")
        findings = [abuseipdb(value), threatfox(value)]
    elif kind in ("url", "domain"):
        findings = [urlhaus(value, kind), threatfox(value), virustotal(value, kind)]
        if kind == "domain":
            notes.append("URLhaus exact lookup is URL-based; a domain-only query is not a complete domain reputation check.")
    elif kind == "hash":
        findings = [threatfox(value), virustotal(value, kind)]
        notes.append("Hash reputation only. GTR does not download or execute files.")
    else:
        notes.append("Input format could not be classified.")
    return {"indicator": value, "type": kind, "findings": findings, "notes": notes}
