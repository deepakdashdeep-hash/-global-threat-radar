"""Optional, privacy-conscious threat-intelligence enrichments for GTR.

CVE data is retrieved from CISA KEV and FIRST EPSS. Domain context uses
Cloudflare DNS-over-HTTPS. URL sandbox submission is always user-initiated.
"""
import ipaddress
import re
from urllib.parse import urlsplit

import requests
import streamlit as st

HEADERS = {"User-Agent": "GlobalThreatRadar/1.5 (defensive threat intelligence)"}
TIMEOUT = 12
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
DOH_URL = "https://cloudflare-dns.com/dns-query"
URLSCAN_SUBMIT_URL = "https://urlscan.io/api/v1/scan"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def is_cve(value):
    return bool(CVE_PATTERN.fullmatch(str(value or "").strip()))


def extract_domain(indicator):
    """Return a public DNS hostname from a domain or HTTP(S) URL."""
    value = str(indicator or "").strip()
    if not value:
        return None
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = parsed.hostname
        _ = parsed.port
    except ValueError:
        return None
    if not host:
        return None
    host = host.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(host) > 253 or "." not in host or host.endswith((".local", ".localhost", ".internal", ".test")):
        return None
    labels = host.split(".")
    if any(
        not label or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        return None
    return host


@st.cache_data(ttl=900, show_spinner=False)
def fetch_domain_context(indicator):
    """Fetch a cached snapshot of common DNS records. This is not a risk verdict."""
    domain = extract_domain(indicator)
    output = {"domain": domain, "records": {}, "errors": [], "source": "Cloudflare DNS over HTTPS"}
    if not domain:
        output["errors"].append("No eligible public domain name could be extracted.")
        return output

    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        try:
            response = requests.get(
                DOH_URL,
                params={"name": domain, "type": record_type},
                headers={"Accept": "application/dns-json", **HEADERS},
                timeout=8,
            )
            response.raise_for_status()
            payload = response.json()
            answers = payload.get("Answer") or []
            output["records"][record_type] = [
                str(row.get("data"))[:500]
                for row in answers[:8]
                if isinstance(row, dict) and row.get("data")
            ] if isinstance(answers, list) else []
            if payload.get("Status") not in (0, 3):
                output["errors"].append(f"{record_type} query returned DNS status {payload.get('Status')}.")
        except (requests.RequestException, ValueError, TypeError) as exc:
            output["records"][record_type] = []
            output["errors"].append(f"{record_type} lookup unavailable ({type(exc).__name__}).")
    output["notes"] = [
        "DNS records describe current public DNS responses; they can change and are not proof of malicious activity.",
        "Queries are sent to Cloudflare's public DNS-over-HTTPS resolver. Do not use for confidential internal hostnames.",
    ]
    return output


@st.cache_data(ttl=3600, show_spinner=False)
def _fetch_kev_catalog():
    response = requests.get(CISA_KEV_URL, headers=HEADERS, timeout=TIMEOUT)
    response.raise_for_status()
    payload = response.json()
    rows = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise ValueError("CISA KEV returned an unexpected catalogue format.")
    return rows


@st.cache_data(ttl=1800, show_spinner=False)
def _fetch_epss(cve):
    response = requests.get(EPSS_URL, params={"cve": cve}, headers=HEADERS, timeout=TIMEOUT)
    response.raise_for_status()
    payload = response.json()
    rows = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise ValueError("FIRST EPSS returned an unexpected response format.")
    return rows


def lookup_cve(value):
    """Return known-exploitation evidence plus an EPSS estimate for a CVE."""
    cve = str(value or "").strip().upper()
    if not is_cve(cve):
        raise ValueError("Enter a valid CVE identifier, for example CVE-2024-3400.")

    findings = []
    notes = [
        "A CISA KEV match means CISA lists this CVE as known exploited in the wild; it does not prove your own systems are affected.",
        "EPSS estimates the probability of exploitation activity in the next 30 days. It is a prioritisation estimate, not proof of exploitation or compromise.",
        "GTR does not test installed software or versions. Check the affected product, version, exposure and vendor remediation guidance.",
    ]
    try:
        rows = _fetch_kev_catalog()
        entry = next(
            (row for row in rows if isinstance(row, dict) and str(row.get("cveID", "")).upper() == cve),
            None,
        )
        if entry:
            vendor = entry.get("vendorProject") or "Not supplied"
            product = entry.get("product") or "Not supplied"
            date_added = entry.get("dateAdded") or "Not supplied"
            ransomware = entry.get("knownRansomwareCampaignUse") or "Not supplied"
            action = entry.get("requiredAction") or "Follow vendor remediation guidance."
            findings.append({
                "Source": "CISA Known Exploited Vulnerabilities (KEV)",
                "Result": "Known exploited",
                "Details": f"{vendor} / {product} · added: {date_added} · known ransomware use: {ransomware} · required action: {action}"[:1200],
                "metadata": {
                    "vendor": vendor,
                    "product": product,
                    "vulnerability_name": entry.get("vulnerabilityName"),
                    "date_added": date_added,
                    "due_date": entry.get("dueDate"),
                    "known_ransomware_campaign_use": ransomware,
                    "required_action": action,
                },
            })
        else:
            findings.append({
                "Source": "CISA Known Exploited Vulnerabilities (KEV)",
                "Result": "No match",
                "Details": "This CVE was not found in the current CISA KEV catalogue snapshot.",
            })
    except (requests.RequestException, ValueError, TypeError) as exc:
        findings.append({
            "Source": "CISA Known Exploited Vulnerabilities (KEV)",
            "Result": "Unavailable",
            "Details": f"Catalogue lookup unavailable ({type(exc).__name__}).",
        })

    try:
        rows = _fetch_epss(cve)
        entry = next(
            (row for row in rows if isinstance(row, dict) and str(row.get("cve", "")).upper() == cve),
            None,
        )
        if entry:
            probability = float(entry.get("epss"))
            percentile = float(entry.get("percentile"))
            if not (0 <= probability <= 1 and 0 <= percentile <= 1):
                raise ValueError("EPSS values were outside the expected 0–1 range.")
            findings.append({
                "Source": "FIRST Exploit Prediction Scoring System (EPSS)",
                "Result": "Informational",
                "Details": f"Estimated 30-day exploitation probability: {probability * 100:.2f}% · percentile: {percentile * 100:.2f}% · score date: {entry.get('date') or 'not supplied'}.",
                "metadata": {
                    "epss_probability": probability,
                    "percentile": percentile,
                    "score_date": entry.get("date"),
                },
            })
        else:
            findings.append({
                "Source": "FIRST Exploit Prediction Scoring System (EPSS)",
                "Result": "Informational",
                "Details": "No current EPSS score was returned for this CVE.",
            })
    except (requests.RequestException, ValueError, TypeError) as exc:
        findings.append({
            "Source": "FIRST Exploit Prediction Scoring System (EPSS)",
            "Result": "Unavailable",
            "Details": f"EPSS lookup unavailable ({type(exc).__name__}).",
        })

    return {"indicator": cve, "type": "cve", "findings": findings, "notes": notes}


def urlscan_configured(settings):
    """Check whether the optional urlscan.io API key is present."""
    return hasattr(settings, "get") and len(str(settings.get("api_key") or "").strip()) >= 16


def validate_public_url(value):
    """Reject non-web, local, credential-bearing and non-public IP URLs."""
    url = str(value or "").strip()
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        _ = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not host:
        return None
    if parsed.username or parsed.password:
        return None
    host = host.rstrip(".").lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".localhost")):
        return None
    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            return None
    except ValueError:
        if "." not in host or len(host) > 253:
            return None
        if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}", host):
            return None
    return url


def submit_unlisted_scan(url, settings):
    """Submit only after a user click, using unlisted rather than public visibility."""
    if not urlscan_configured(settings):
        return {"ok": False, "status": "not_configured", "message": "urlscan.io API key is not configured."}
    safe_url = validate_public_url(url)
    if not safe_url:
        return {"ok": False, "status": "invalid_url", "message": "Only public HTTP or HTTPS URLs are accepted."}
    try:
        response = requests.post(
            URLSCAN_SUBMIT_URL,
            headers={
                "API-Key": str(settings.get("api_key")).strip(),
                "Content-Type": "application/json",
                **HEADERS,
            },
            json={"url": safe_url, "visibility": "unlisted"},
            timeout=18,
        )
        if response.status_code == 429:
            return {"ok": False, "status": "rate_limited", "message": "urlscan.io rate limit reached. Try again later."}
        response.raise_for_status()
        payload = response.json()
        scan_id = str(payload.get("uuid") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9-]{20,64}", scan_id):
            return {"ok": False, "status": "invalid_response", "message": "urlscan.io did not return a valid scan identifier."}
        return {
            "ok": True,
            "status": "submitted",
            "scan_id": scan_id,
            "result_url": f"https://urlscan.io/result/{scan_id}/",
            "visibility": "unlisted",
        }
    except requests.RequestException as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        detail = f"HTTP {status}" if status else type(exc).__name__
        return {"ok": False, "status": "failed", "message": f"urlscan.io submission failed ({detail})."}
    except (ValueError, TypeError):
        return {"ok": False, "status": "invalid_response", "message": "urlscan.io returned an unreadable response."}


def is_amtso_phishing_test_page(value):
    """Identify the official AMTSO phishing-test page, not a live malicious site."""
    text = str(value or "").strip()
    if not text:
        return False
    try:
        parsed = urlsplit(text if "://" in text else "//" + text)
        hostname = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    host_is_amtso = hostname == "amtso.org" or hostname.endswith(".amtso.org")
    path = (parsed.path or "").lower()
    return host_is_amtso and "phishing" in path and (
        "feature-settings-check" in path or "phishing-test" in path
    )
