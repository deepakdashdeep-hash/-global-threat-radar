"""Personal data exposure reports built on Have I Been Pwned (HIBP).

The report combines HIBP's breach evidence with a GTR-specific recovery plan.
It never retrieves, stores or displays plaintext passwords or stolen records.
The email address is sent to HIBP using its authenticated direct-search API;
the UI must obtain explicit consent before calling this module.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from threading import Lock
from time import monotonic, sleep
from urllib.parse import quote

import requests


HIBP_API = "https://haveibeenpwned.com/api/v3"
HIBP_SOURCE_URL = "https://haveibeenpwned.com"
LEAKCHECK_PUBLIC_API = "https://leakcheck.io/api/public"
LEAKCHECK_SOURCE_URL = "https://leakcheck.io/"
TIMEOUT = (4, 15)
_LEAKCHECK_RATE_LOCK = Lock()
_LEAKCHECK_LAST_REQUEST_AT = 0.0
USER_AGENT = "GlobalThreatRadar/1.0 (personal exposure report; defensive use)"


class ExposureProviderError(RuntimeError):
    """Safe-to-display HIBP provider or configuration error."""


def normalise_email(email: str) -> str:
    value = str(email or "").strip().lower()
    if len(value) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        raise ValueError("Enter a valid email address.")
    return value


def hibp_configured(api_key: str | None) -> bool:
    key = str(api_key or "").strip()
    return bool(re.fullmatch(r"[0-9a-fA-F]{32}", key))


def _normalise_breach(row: dict) -> dict:
    data_classes = row.get("DataClasses") or []
    if not isinstance(data_classes, list):
        data_classes = []
    categories = sorted({
        str(value).strip()[:80]
        for value in data_classes
        if isinstance(value, str) and value.strip()
    })
    return {
        "name": str(row.get("Name") or "Unknown breach")[:120],
        "title": str(row.get("Title") or row.get("Name") or "Unknown breach")[:160],
        "domain": str(row.get("Domain") or "")[:180],
        "breach_date": str(row.get("BreachDate") or "")[:20],
        "added_date": str(row.get("AddedDate") or "")[:40],
        "modified_date": str(row.get("ModifiedDate") or "")[:40],
        "data_classes": categories,
        "is_verified": bool(row.get("IsVerified")),
        "is_sensitive": bool(row.get("IsSensitive")),
        "is_unverified": not bool(row.get("IsVerified")),
        "is_stealer_log": bool(row.get("IsStealerLog")),
        "is_malware": bool(row.get("IsMalware")),
        "is_spam_list": bool(row.get("IsSpamList")),
        "is_retired": bool(row.get("IsRetired")),
    }


def build_recovery_plan(
    breaches: list[dict],
    display_name: str = "",
    matched_data_classes: list[str] | None = None,
    breach_count: int | None = None,
) -> dict:
    """Translate provider data classes into a personalised, ordered remediation plan."""
    categories = {
        str(item).strip().lower()
        for breach in breaches
        for item in breach.get("data_classes", [])
        if isinstance(item, str) and item.strip()
    }
    categories.update(
        str(item).strip().lower()
        for item in (matched_data_classes or [])
        if isinstance(item, str) and item.strip()
    )
    high_risk = {
        "password", "passwords", "password hash", "password hashes", "password hint", "password hints",
        "credit card", "credit cards", "bank account", "bank account numbers",
        "financial data", "payment details", "auth tokens", "session tokens",
        "cookies", "aadhar cards", "aadhaar numbers", "pan numbers",
        "social security numbers", "government issued ids",
    }
    high_risk_present = bool(categories.intersection(high_risk)) or any(
        breach.get("is_stealer_log") or breach.get("is_malware")
        for breach in breaches
    )

    actions = []
    if categories.intersection({"password", "passwords", "password hash", "password hashes", "password hint", "password hints", "usernames", "username", "email", "email address", "email addresses"}):
        actions.append({
            "priority": "Do first",
            "title": "Change reused passwords",
            "detail": "Change the password on the affected service and every other account where you reused it. Use a unique password or passphrase for each account.",
        })
    if categories.intersection({"auth tokens", "session tokens", "cookies", "browser cookies", "device tokens"}):
        actions.append({
            "priority": "Do first",
            "title": "Sign out existing sessions",
            "detail": "Use each important service's security settings to sign out of all devices, revoke unknown sessions and reconnect trusted devices.",
        })
    if categories.intersection({"credit card", "credit cards", "bank account", "bank account numbers", "financial data", "payment details"}):
        actions.append({
            "priority": "Urgent",
            "title": "Contact your bank or card provider",
            "detail": "Use the official app or the number printed on your card. Ask about monitoring, blocking or replacing exposed payment credentials where appropriate.",
        })
    if categories.intersection({"phone numbers", "phone"}):
        actions.append({
            "priority": "High",
            "title": "Protect your mobile number",
            "detail": "Ask your mobile operator about SIM-swap protection and secure your account PIN. Be alert for unexpected loss of mobile service or OTP messages.",
        })
    if categories.intersection({"dates of birth", "date of birth", "birthdate", "physical addresses", "postal address", "addresses", "address", "names", "name", "first_name", "last_name", "full_name"}):
        actions.append({
            "priority": "High",
            "title": "Watch for identity-based scams",
            "detail": "Be cautious of callers or messages that use personal details to sound genuine. Do not share OTPs or approve account changes on an unsolicited request.",
        })
    if categories.intersection({"security questions and answers", "security questions"}):
        actions.append({
            "priority": "High",
            "title": "Replace exposed security answers",
            "detail": "Update account recovery questions and avoid answers that can be found from public profiles or personal information.",
        })
    if any(breach.get("is_stealer_log") or breach.get("is_malware") for breach in breaches):
        actions.append({
            "priority": "Urgent",
            "title": "Check devices for infostealer activity",
            "detail": "Run a reputable security scan, remove suspicious browser extensions and apps, and change important passwords from a trusted, clean device.",
        })
    if not actions:
        actions.append({
            "priority": "Preventive",
            "title": "Strengthen account protection",
            "detail": "Enable multi-factor authentication, use unique passwords and review recovery email addresses and phone numbers on important accounts.",
        })
    actions.append({
        "priority": "Ongoing",
        "title": "Watch for targeted phishing",
        "detail": "Treat unexpected password-reset messages, delivery alerts, payment requests and calls using leaked details with extra caution. Open services through their official apps or saved bookmarks.",
    })

    if not breaches:
        risk = "No known match"
    elif high_risk_present:
        risk = "High exposure"
    else:
        risk = "Exposure found"

    name = str(display_name or "").strip()[:100]
    greeting = f"Recovery guidance for {name}" if name else "Your recovery guidance"
    return {
        "risk": risk,
        "greeting": greeting,
        "matched_data_classes": sorted(
            {item for breach in breaches for item in breach.get("data_classes", [])}
            | {item for item in (matched_data_classes or []) if isinstance(item, str) and item.strip()}
        ),
        "actions": actions,
        "breach_count": len(breaches) if breach_count is None else max(0, int(breach_count)),
        "hibp_attribution": "Breach data supplied by Have I Been Pwned (HIBP).",
        "hibp_url": HIBP_SOURCE_URL,
    }


def search_email_exposure(email: str, api_key: str, display_name: str = "", session=None) -> dict:
    """Fetch breach metadata for one user-authorised email from HIBP Core/Pro."""
    clean_email = normalise_email(email)
    key = str(api_key or "").strip()
    if not hibp_configured(key):
        raise ExposureProviderError(
            "The HIBP API key is missing or malformed. Add a valid HIBP_API_KEY in the GTR server environment."
        )

    client = session or requests
    url = f"{HIBP_API}/breachedAccount/{quote(clean_email, safe='')}"
    try:
        response = client.get(
            url,
            params={"truncateResponse": "false"},
            headers={
                "hibp-api-key": key,
                "user-agent": USER_AGENT,
                "accept": "application/json",
            },
            timeout=TIMEOUT,
        )
    except requests.RequestException:
        raise ExposureProviderError(
            "Have I Been Pwned could not be reached. Your free report or paid credit has not been consumed."
        ) from None

    if response.status_code == 404:
        breaches = []
    elif response.status_code == 401:
        raise ExposureProviderError("HIBP rejected the API key. Check the HIBP subscription key in Render.")
    elif response.status_code == 403:
        raise ExposureProviderError("HIBP denied this request. Check the subscription tier and API permissions.")
    elif response.status_code == 429:
        raise ExposureProviderError("HIBP rate limit reached. Please try again later; no report credit has been consumed.")
    else:
        try:
            response.raise_for_status()
        except requests.HTTPError:
            raise ExposureProviderError(
                f"HIBP returned an HTTP {getattr(response, 'status_code', 'error')} response. No report credit has been consumed."
            ) from None
        try:
            payload = response.json()
        except ValueError:
            raise ExposureProviderError("HIBP returned an unreadable response. No report credit has been consumed.") from None
        if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
            raise ExposureProviderError("HIBP returned an unexpected response format. No report credit has been consumed.")
        breaches = [_normalise_breach(row) for row in payload]

    breaches.sort(key=lambda item: (item.get("breach_date", ""), item.get("added_date", "")), reverse=True)
    plan = build_recovery_plan(breaches, display_name)
    return {
        "success": True,
        "email": clean_email,
        "status": "Exposure found" if breaches else "No known match",
        "breaches": breaches,
        "recovery_plan": plan,
        "source": "Have I Been Pwned",
        "source_url": HIBP_SOURCE_URL,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "privacy_note": (
            "The email address was sent to HIBP for this requested check. "
            "GTR does not receive, display or store plaintext passwords or stolen records."
        ),
        "scope_note": (
            "This result covers HIBP's indexed breach records for this email only. "
            "It is not a complete dark-web search and a no-match result does not prove that no data was exposed."
        ),
    }


def search_email_exposure_public(email: str, display_name: str = "", session=None) -> dict:
    """Search the free LeakCheck Public API; it returns source metadata, never leaked values."""
    global _LEAKCHECK_LAST_REQUEST_AT

    clean_email = normalise_email(email)
    client = session or requests
    try:
        # LeakCheck's Public API is limited to one request per second. Serialize
        # calls in this Streamlit process so concurrent users do not burst past it.
        with _LEAKCHECK_RATE_LOCK:
            elapsed = monotonic() - _LEAKCHECK_LAST_REQUEST_AT
            if elapsed < 1.05:
                sleep(1.05 - elapsed)
            _LEAKCHECK_LAST_REQUEST_AT = monotonic()
            response = client.get(
                LEAKCHECK_PUBLIC_API,
                params={"check": clean_email},
                headers={
                    "user-agent": USER_AGENT,
                    "accept": "application/json",
                },
                timeout=TIMEOUT,
            )
    except requests.RequestException:
        raise ExposureProviderError(
            "LeakCheck could not be reached. Your free report or paid credit has not been consumed."
        ) from None

    status_code = getattr(response, "status_code", 200)
    if status_code == 429:
        raise ExposureProviderError(
            "LeakCheck's public rate limit has been reached. Please try again shortly; no report credit has been consumed."
        )
    try:
        response.raise_for_status()
    except requests.HTTPError:
        raise ExposureProviderError(
            f"LeakCheck returned an HTTP {status_code} response. No report credit has been consumed."
        ) from None

    try:
        payload = response.json()
    except ValueError:
        raise ExposureProviderError(
            "LeakCheck returned an unreadable response. No report credit has been consumed."
        ) from None
    if not isinstance(payload, dict):
        raise ExposureProviderError(
            "LeakCheck returned an unexpected response format. No report credit has been consumed."
        )

    success = payload.get("success") is True
    error = str(payload.get("error") or "").strip()
    if not success and error.casefold() != "not found":
        raise ExposureProviderError(
            "LeakCheck could not complete this lookup: "
            + (error[:160] if error else "unexpected provider response")
            + ". No report credit has been consumed."
        )

    if success:
        try:
            found = max(0, int(payload.get("found") or 0))
        except (TypeError, ValueError):
            raise ExposureProviderError(
                "LeakCheck returned an invalid match count. No report credit has been consumed."
            ) from None
        raw_fields = payload.get("fields") or []
        raw_sources = payload.get("sources") or []
        if not isinstance(raw_fields, list) or not isinstance(raw_sources, list):
            raise ExposureProviderError(
                "LeakCheck returned incomplete breach metadata. No report credit has been consumed."
            )
    else:
        found, raw_fields, raw_sources = 0, [], []

    matched_fields = sorted({
        str(value).strip()[:80]
        for value in raw_fields
        if isinstance(value, str) and value.strip()
    })

    breaches = []
    for row in raw_sources:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or "").strip()[:160]
        if not name:
            continue
        date_value = str(row.get("date") or "").strip()[:20]
        breaches.append({
            "name": name,
            "title": name,
            "domain": "",
            "breach_date": date_value,
            "added_date": "",
            "data_classes": [],
            "is_verified": None,
            "is_unverified": None,
            "is_stealer_log": False,
            "is_malware": False,
        })

    plan = build_recovery_plan(
        breaches,
        display_name,
        matched_data_classes=matched_fields,
        breach_count=found,
    )
    return {
        "success": True,
        "email": clean_email,
        "status": "Exposure found" if found or matched_fields or breaches else "No known match",
        "breaches": breaches,
        "recovery_plan": plan,
        "source": "LeakCheck Public API",
        "source_url": LEAKCHECK_SOURCE_URL,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "privacy_note": (
            "The email address was sent to LeakCheck for this requested check. "
            "The Public API returns breach-source names and exposed-data categories, "
            "not passwords or the underlying leaked values."
        ),
        "scope_note": (
            "This result covers LeakCheck's indexed records for this email only. "
            "It is not a complete search of every breach, dark-web marketplace or private forum. "
            "A no-match result does not prove that no data has ever been exposed."
        ),
    }
