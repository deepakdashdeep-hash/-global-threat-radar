import os
import re
import ipaddress
import base64
import requests

TIMEOUT = 15
HEADERS = {"User-Agent": "GlobalThreatRadar/1.2 defensive-threat-intelligence"}

def get_secret(name):
    """Read Streamlit secrets first, then environment variables."""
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

def _error_text(exc):
    return str(exc).replace("\n", " ")[:180]

def _provider_error(provider, detail):
    return {"Source": provider, "Result": "Unavailable", "Details": str(detail)[:220]}

def _normalise_threatfox_payload(payload):
    """
    ThreatFox normally returns data as a list on a match, and null/no_result
    when no match exists. Handle documented no-result forms and unexpected
    response shapes without treating them as clean.
    """
    if not isinstance(payload, dict):
        return None, f"Expected a JSON object; received {type(payload).__name__}"

    status = payload.get("query_status")
    data = payload.get("data")

    if status == "no_result":
        return [], None

    if isinstance(data, list):
        return data, None

    # Some API/proxy/error responses may use null for data.
    if data is None and status in ("ok", "no_result"):
        return [], None

    if data is None:
        return None, f"Unexpected provider response (query_status={status!r}; data=null)"

    if isinstance(data, dict):
        # A single record can be safely treated as one result only when it
        # looks like an IOC record, rather than an error envelope.
        if any(k in data for k in ("ioc", "threat_type", "malware", "first_seen")):
            return [data], None
        return None, f"Provider returned an object instead of an IOC list (query_status={status!r})"

    if isinstance(data, str):
        return None, f"Provider returned a text message instead of IOC data: {data[:120]}"

    return None, f"Provider data had unexpected type: {type(data).__name__}"

def threatfox(value):
    auth_key = get_secret("ABUSECH_AUTH_KEY")
    if not auth_key:
        return {"Source": "ThreatFox", "Result": "Not configured",
                "Details": "Add ABUSECH_AUTH_KEY in Streamlit app Secrets"}

    try:
        response = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "search_ioc", "search_term": value, "exact_match": True},
            headers={**HEADERS, "Auth-Key": auth_key},
            timeout=TIMEOUT,
        )
        response.raise_for_status()
        try:
            payload = response.json()
        except ValueError:
            return _provider_error("ThreatFox", "Provider response was not valid JSON")

        rows, problem = _normalise_threatfox_payload(payload)
        if problem:
            return _provider_error("ThreatFox", problem)

        if not rows:
            return {"Source": "ThreatFox", "Result": "No match",
                    "Details": "ThreatFox returned no current exact IOC record. This does not establish that the indicator is benign."}

        first = rows[0]
        if not isinstance(first, dict):
            return _provider_error("ThreatFox", "IOC record was not a JSON object")

        details = (
            f'Threat: {first.get("threat_type", "not supplied")} · '
            f'Malware: {first.get("malware_printable") or first.get("malware") or "not supplied"} · '
            f'Confidence: {first.get("confidence_level", "not supplied")} · '
            f'First seen: {first.get("first_seen", "not supplied")} · '
            f'Last seen: {first.get("last_seen", "not supplied")}'
        )
        return {"Source": "ThreatFox", "Result": "Match", "Details": details}

    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return _provider_error("ThreatFox", f"HTTP {status}: {_error_text(exc)}")
    except requests.RequestException as exc:
        return _provider_error("ThreatFox", f"Network error: {_error_text(exc)}")
    except Exception as exc:
        return _provider_error("ThreatFox", f"Unexpected client error: {_error_text(exc)}")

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
            "Result": "Report found" if reports > 0 else "No reports",
            "Details": (
                f'{reports} reports · abuse confidence: {data.get("abuseConfidenceScore", 0)}% · '
                f'last reported: {data.get("lastReportedAt") or "not reported"}'
            ),
        }
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return _provider_error("AbuseIPDB", f"HTTP {status}: {_error_text(exc)}")
    except Exception as exc:
        return _provider_error("AbuseIPDB", _error_text(exc))

def extract_virustotal_file_metadata(payload, file_hash):
    """Extract only documented file attributes from one VirusTotal v3 file object."""
    data = payload.get("data") if isinstance(payload, dict) else None
    attributes = data.get("attributes", {}) if isinstance(data, dict) else {}
    if not isinstance(attributes, dict):
        attributes = {}

    stats = attributes.get("last_analysis_stats") or {}
    if not isinstance(stats, dict):
        stats = {}

    raw_results = attributes.get("last_analysis_results") or {}
    detections = []
    if isinstance(raw_results, dict):
        for engine, item in raw_results.items():
            if not isinstance(item, dict):
                continue
            category = str(item.get("category") or "").lower()
            if category in ("malicious", "suspicious"):
                detections.append({
                    "Engine": item.get("engine_name") or engine,
                    "Verdict": category.title(),
                    "Detection name": item.get("result") or "Name not supplied",
                    "Engine version": item.get("engine_version") or "Not supplied",
                    "Engine update": item.get("engine_update") or "Not supplied",
                })

    names = attributes.get("names") or []
    if not isinstance(names, list):
        names = []
    names = [str(name) for name in names if isinstance(name, str) and name.strip()][:30]

    sandbox_verdicts = attributes.get("sandbox_verdicts") or {}
    sandbox_families = []
    if isinstance(sandbox_verdicts, dict):
        for sandbox_name, verdict in sandbox_verdicts.items():
            if not isinstance(verdict, dict):
                continue
            malware_names = verdict.get("malware_names") or []
            if isinstance(malware_names, list):
                for family in malware_names:
                    if isinstance(family, str) and family.strip():
                        sandbox_families.append({
                            "Sandbox": sandbox_name,
                            "Family": family,
                            "Category": verdict.get("category") or "Not supplied",
                            "Confidence": verdict.get("confidence", "Not supplied"),
                        })

    return {
        "sha256": attributes.get("sha256") or file_hash,
        "sha1": attributes.get("sha1"),
        "md5": attributes.get("md5"),
        "meaningful_name": attributes.get("meaningful_name"),
        "names": names,
        "size": attributes.get("size"),
        "type_description": attributes.get("type_description"),
        "type_tag": attributes.get("type_tag"),
        "magic": attributes.get("magic"),
        "tags": attributes.get("tags") or [],
        "times_submitted": attributes.get("times_submitted"),
        "reputation": attributes.get("reputation"),
        "first_submission_date": attributes.get("first_submission_date"),
        "last_submission_date": attributes.get("last_submission_date"),
        "last_analysis_date": attributes.get("last_analysis_date"),
        "last_analysis_stats": stats,
        "detections": detections[:50],
        "sandbox_families": sandbox_families[:30],
        "source_url": f"https://www.virustotal.com/gui/file/{attributes.get('sha256') or file_hash}",
    }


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
            return {"Source": "VirusTotal", "Result": "No match",
                    "Details": "No record returned; this is not proof of benign status"}
        response.raise_for_status()
        payload = response.json()
        attributes = payload.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(value for value in stats.values() if isinstance(value, (int, float)))
        finding = {
            "Source": "VirusTotal",
            "Result": "Match" if malicious or suspicious else "No match",
            "Details": f"{malicious} malicious · {suspicious} suspicious · {total} engines",
        }
        if kind == "hash":
            finding["metadata"] = extract_virustotal_file_metadata(payload, value)
        return finding
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return _provider_error("VirusTotal", f"HTTP {status}: {_error_text(exc)}")
    except Exception as exc:
        return _provider_error("VirusTotal", _error_text(exc))

def investigate(value):
    kind = classify(value)
    findings, notes = [], []

    if kind == "ip":
        address = ipaddress.ip_address(value)
        if not address.is_global:
            notes.append("This is not a globally routable public IP; public reputation coverage may be limited.")
        findings = [abuseipdb(value), threatfox(value)]
    elif kind in ("url", "domain"):
        findings = [threatfox(value), virustotal(value, kind)]
        if kind == "url":
            # URLhaus API requires authenticated URL lookup.
            auth_key = get_secret("ABUSECH_AUTH_KEY")
            if not auth_key:
                findings.append({"Source": "URLhaus", "Result": "Not configured",
                                 "Details": "Add ABUSECH_AUTH_KEY in Streamlit app Secrets"})
            else:
                try:
                    response = requests.post(
                        "https://urlhaus-api.abuse.ch/v1/url/",
                        data={"url": value},
                        headers={**HEADERS, "Auth-Key": auth_key},
                        timeout=TIMEOUT,
                    )
                    response.raise_for_status()
                    payload = response.json()
                    if payload.get("query_status") == "ok":
                        findings.append({"Source": "URLhaus", "Result": "Match",
                                         "Details": f'{payload.get("threat", "Threat listing")} · status: {payload.get("url_status", "unknown")} · added: {payload.get("date_added", "not supplied")}'})
                    elif payload.get("query_status") == "no_results":
                        findings.append({"Source": "URLhaus", "Result": "No match",
                                         "Details": "No exact URL record returned."})
                    else:
                        findings.append(_provider_error("URLhaus", f"Unexpected response: {str(payload)[:160]}"))
                except Exception as exc:
                    findings.append(_provider_error("URLhaus", _error_text(exc)))
        if kind == "domain":
            notes.append("Domain-only lookup does not enumerate every URL hosted on that domain.")
    elif kind == "hash":
        findings = [threatfox(value), virustotal(value, kind)]
        notes.append("Hash reputation only. GTR does not download or execute files.")
    else:
        notes.append("Input format could not be classified.")

    return {"indicator": value, "type": kind, "findings": findings, "notes": notes}
