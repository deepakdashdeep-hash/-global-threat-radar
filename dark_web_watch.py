"""Defensive dark-web ransomware leak-site intelligence integration.

This module consumes Ransomware.live's authenticated Pro API. It does not
connect to Tor, open leak-site posts, download stolen data, or verify a
ransomware group's allegation. Every record is explicitly labelled as a
provider-reported leak-site claim.
"""
from datetime import datetime, timezone
from hashlib import sha256
from urllib.parse import urlsplit

import requests


API_BASE = "https://api-pro.ransomware.live"
VICTIMS_ENDPOINT = API_BASE + "/victims"
SOURCE_HOME = "https://www.ransomware.live"
USER_AGENT = "GlobalThreatRadar/1.0 (+https://global-threat-radar-cui8.onrender.com)"
REQUEST_TIMEOUT = (3.05, 10)
MAX_RESPONSE_BYTES = 5_000_000


def ransomware_live_configured(api_key=None):
    """Return True only when a non-empty server-side API key is available."""
    return bool(str(api_key or "").strip())


def _safe_api_response(response):
    """Reject redirects away from the provider's official API hostname."""
    final_url = getattr(response, "url", VICTIMS_ENDPOINT) or VICTIMS_ENDPOINT
    parsed = urlsplit(str(final_url))
    return (
        parsed.scheme == "https"
        and parsed.hostname == "api-pro.ransomware.live"
        and not parsed.username
        and not parsed.password
    )


def _normalise_victim(row):
    if not isinstance(row, dict):
        return None
    website = str(
        row.get("website") or row.get("domain") or row.get("victim")
        or row.get("company") or row.get("name") or ""
    ).strip()[:240]
    group = str(
        row.get("group") or row.get("group_name") or row.get("ransomware_group")
        or row.get("actor") or "Ransomware group not supplied"
    ).strip()[:120]
    discovered = str(
        row.get("discovered") or row.get("published") or row.get("date")
        or row.get("published_at") or ""
    ).strip()[:80]
    country = str(row.get("country") or row.get("country_code") or "Not supplied").strip()[:80]
    sector = str(
        row.get("activity") or row.get("sector") or row.get("industry") or "Not supplied"
    ).strip()[:120]
    description = str(row.get("description") or row.get("summary") or "").strip()[:600]
    post_url = str(row.get("post_url") or row.get("url") or "").strip()[:500]

    if not website and not description:
        return None
    raw_id = str(row.get("id") or "").strip()
    fingerprint = "|".join((raw_id, website.lower(), group.lower(), discovered))
    event_id = sha256(fingerprint.encode("utf-8", errors="replace")).hexdigest()[:24]

    parsed_post = urlsplit(post_url) if post_url else None
    post_reference = ""
    if parsed_post and parsed_post.hostname:
        host = parsed_post.hostname.lower()
        if host.endswith(".onion"):
            post_reference = "Tor onion post reference withheld (not opened)"
        elif parsed_post.scheme == "https":
            post_reference = "Provider supplied post reference (not opened)"

    return {
        "id": event_id,
        "website": website or "Organisation not named",
        "group": group,
        "discovered": discovered or "Date not supplied",
        "country": country,
        "sector": sector,
        "description": description or "No additional public description supplied.",
        "post_reference": post_reference,
        "source": "Ransomware.live",
        "source_label": "DARK WEB / RANSOMWARE LEAK-SITE INTELLIGENCE",
        "alert_type": "Ransomware leak-site claim",
        "verification": (
            "Provider-reported ransomware-group claim. GTR has not independently verified "
            "that the organisation was breached or that the alleged data is authentic."
        ),
        "source_url": SOURCE_HOME,
        "is_dark_web_source_match": True,
    }


def parse_victims_payload(payload):
    """Normalise API victim records; ignore unexpected response structures."""
    if isinstance(payload, dict):
        rows = payload.get("victims")
        if rows is None:
            rows = payload.get("data")
    else:
        rows = payload
    if not isinstance(rows, list):
        return []
    items = []
    seen = set()
    for row in rows:
        item = _normalise_victim(row)
        if item and item["id"] not in seen:
            seen.add(item["id"])
            items.append(item)
    return items


def fetch_ransomware_live_victims(api_key, year=None, month=None, session=None):
    """Fetch one monthly batch of ransomware leak-site victim claims.

    Requires a Ransomware.live Pro API key. No onion post links are opened.
    """
    if not ransomware_live_configured(api_key):
        return {
            "configured": False,
            "status": "Not configured",
            "message": "Add RANSOMWARE_LIVE_API_KEY to the server environment to enable live dark-web leak-site alerts.",
            "source": "Ransomware.live",
            "source_url": SOURCE_HOME,
            "items": [],
            "fetched_at": "",
        }

    now = datetime.now(timezone.utc)
    year = int(year if year is not None else now.year)
    month = int(month if month is not None else now.month)
    if year < 2020 or year > now.year + 1 or month < 1 or month > 12:
        return {
            "configured": True,
            "status": "Invalid date filter",
            "message": "The requested month or year is invalid.",
            "source": "Ransomware.live",
            "source_url": SOURCE_HOME,
            "items": [],
            "fetched_at": "",
        }

    client = session or requests
    try:
        response = client.get(
            VICTIMS_ENDPOINT,
            params={"year": year, "month": f"{month:02d}"},
            headers={
                "X-API-KEY": str(api_key).strip(),
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
            },
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
        if not _safe_api_response(response):
            return {
                "configured": True,
                "status": "Temporarily unavailable",
                "message": "The provider response did not come from the official Ransomware.live API host.",
                "source": "Ransomware.live",
                "source_url": SOURCE_HOME,
                "items": [],
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "year": year,
                "month": month,
            }
        body = getattr(response, "content", b"")
        if body and len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("The provider response exceeded the 5 MB safety limit.")
        payload = response.json()
        items = parse_victims_payload(payload)
        items.sort(key=lambda item: item.get("discovered", ""), reverse=True)
        return {
            "configured": True,
            "status": "Available" if items else "No reported victim posts for this month",
            "message": (
                "Records are ransomware-group leak-site claims indexed by Ransomware.live. "
                "They are not independently confirmed breach notifications."
            ),
            "source": "Ransomware.live",
            "source_url": SOURCE_HOME,
            "items": items[:500],
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "year": year,
            "month": month,
        }
    except requests.HTTPError as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        detail = "API authentication failed or the provider rejected the request." if status_code in (401, 403) else "The provider returned an HTTP error."
    except requests.RequestException:
        detail = "The live provider could not be reached. Check the service or try again shortly."
    except (ValueError, TypeError):
        detail = "The provider response was not in the expected safe JSON format."
    except Exception:
        detail = "The provider request failed unexpectedly."

    return {
        "configured": True,
        "status": "Temporarily unavailable",
        "message": detail,
        "source": "Ransomware.live",
        "source_url": SOURCE_HOME,
        "items": [],
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "year": year,
        "month": month,
    }


def match_watch_terms(items, terms):
    """Return provider records matching user-entered organisation/domain keywords."""
    clean_terms = [str(term or "").strip().lower() for term in (terms or [])]
    clean_terms = [term for term in clean_terms if len(term) >= 3]
    matches = []
    for item in items or []:
        haystack = " ".join(
            str(item.get(key, "")) for key in ("website", "group", "sector", "description")
        ).lower()
        matched = [term for term in clean_terms if term in haystack]
        if matched:
            record = dict(item)
            record["matched_watch_terms"] = matched
            matches.append(record)
    return matches
