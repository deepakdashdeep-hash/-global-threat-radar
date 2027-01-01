"""Persistent one-complete-investigation-per-user-per-day quota.

Uses Supabase Postgres RPCs so counters are shared across app sessions and
survive Streamlit restarts. All dates are calculated in Asia/Kolkata.
"""

from datetime import date, datetime
from zoneinfo import ZoneInfo

import requests

from security_utils import is_supabase_service_key

TIMEOUT_SECONDS = 8
INDIA_TIMEZONE = ZoneInfo("Asia/Kolkata")
RPC_RESERVE = "gtr_reserve_daily_lookup"
RPC_FINISH = "gtr_finish_daily_lookup"
RPC_RELEASE = "gtr_release_daily_lookup"
RPC_PUBLIC_BETA_READY = "gtr_public_beta_limits_ready"
RPC_RESERVE_TOOL_FREE = "gtr_reserve_tool_free_check"
RPC_FINISH_TOOL_FREE = "gtr_finish_tool_free_check"
RPC_RELEASE_TOOL_FREE = "gtr_release_tool_free_check"
FREE_TOOL_KEYS = {"link", "message", "file", "advanced_ioc"}

COMPLETE_PROVIDER_RESULTS = {
    "Match",
    "Report found",
    "No match",
    "No reports",
    "Known exploited",
    "Informational",
}


def rate_limit_configured(settings) -> bool:
    """Return True only when the server-side Supabase URL and secret key exist."""
    if not hasattr(settings, "get"):
        return False
    project_url = str(settings.get("supabase_url") or "").strip().rstrip("/")
    secret_key = str(settings.get("secret_key") or "").strip()
    return project_url.startswith("https://") and is_supabase_service_key(secret_key)


def india_calendar_date(value=None) -> str:
    """Return an ISO date in India Standard Time."""
    if value is None:
        return datetime.now(INDIA_TIMEZONE).date().isoformat()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=INDIA_TIMEZONE)
        return value.astimezone(INDIA_TIMEZONE).date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    raise TypeError("value must be a date or datetime")


def report_is_complete(result, ip_profile=None) -> bool:
    """
    A report is complete only when every applicable primary source returned
    a conclusive match/no-match result. Unconfigured or unavailable sources
    make it incomplete and it does not consume the daily allowance.

    IP reports also require both RDAP and RIPEstat enrichment to be returned.
    """
    if not isinstance(result, dict):
        return False
    findings = result.get("findings")
    if not isinstance(findings, list) or not findings:
        return False

    for finding in findings:
        if not isinstance(finding, dict):
            return False
        if finding.get("Result") not in COMPLETE_PROVIDER_RESULTS:
            return False

    if result.get("type") == "ip":
        if not isinstance(ip_profile, dict):
            return False
        sources = ip_profile.get("sources") or []
        source_names = {
            item.get("name")
            for item in sources
            if isinstance(item, dict)
        }
        if not {"RDAP", "RIPEstat"}.issubset(source_names):
            return False

    return True


def _headers(secret_key):
    headers = {
        "apikey": secret_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    # Legacy service_role keys are JWTs; current sb_secret_ keys are not.
    if not secret_key.startswith("sb_secret_"):
        headers["Authorization"] = f"Bearer {secret_key}"
    return headers


def _rpc(settings, function_name, payload):
    if not rate_limit_configured(settings):
        raise RuntimeError("Daily quota database is not configured.")
    project_url = str(settings.get("supabase_url")).strip().rstrip("/")
    secret_key = str(settings.get("secret_key")).strip()
    response = requests.post(
        f"{project_url}/rest/v1/rpc/{function_name}",
        headers=_headers(secret_key),
        json=payload,
        timeout=TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return response.json()


def reserve_daily_lookup(user_email, settings, usage_date=None):
    """
    Atomically reserve today's investigation slot.

    Returns (allowed, status, attempt_id). Incomplete/abandoned reservations
    can be replaced after the 30-minute lease; completed reports cannot.
    """
    email = str(user_email or "").strip().lower()
    if not email or "@" not in email:
        return False, "invalid_user", None
    if not rate_limit_configured(settings):
        return False, "not_configured", None

    payload = {
        "p_user_email": email,
        "p_usage_date": india_calendar_date(usage_date),
    }
    try:
        result = _rpc(settings, RPC_RESERVE, payload)
    except (requests.RequestException, ValueError, TypeError, RuntimeError):
        return False, "unavailable", None

    if not isinstance(result, dict):
        return False, "invalid_response", None
    status = result.get("status")
    if status == "reserved" and result.get("attempt_id"):
        return True, "reserved", str(result["attempt_id"])
    if status in ("completed", "in_progress", "attempt_limit_reached", "global_limit_reached"):
        return False, status, None
    return False, "invalid_response", None


def finish_daily_lookup(user_email, settings, attempt_id, usage_date=None) -> bool:
    """Mark a reserved slot as consumed after a complete report is ready."""
    payload = {
        "p_user_email": str(user_email or "").strip().lower(),
        "p_usage_date": india_calendar_date(usage_date),
        "p_attempt_id": str(attempt_id),
    }
    try:
        return _rpc(settings, RPC_FINISH, payload) is True
    except (requests.RequestException, ValueError, TypeError, RuntimeError):
        return False


def release_daily_lookup(user_email, settings, attempt_id, usage_date=None) -> bool:
    """Release a reservation after a failed or incomplete report."""
    payload = {
        "p_user_email": str(user_email or "").strip().lower(),
        "p_usage_date": india_calendar_date(usage_date),
        "p_attempt_id": str(attempt_id),
    }
    try:
        return _rpc(settings, RPC_RELEASE, payload) is True
    except (requests.RequestException, ValueError, TypeError, RuntimeError):
        return False


def public_beta_limits_ready(settings) -> bool:
    """Fail closed unless the public-beta attempt-cap migration is installed."""
    if not rate_limit_configured(settings):
        return False
    try:
        return _rpc(settings, RPC_PUBLIC_BETA_READY, {}) is True
    except (requests.RequestException, ValueError, TypeError, RuntimeError):
        return False


def reserve_tool_free_check(user_email, settings, tool_key, usage_date=None):
    """Atomically reserve one lifetime free check for this account/tool pair."""
    email = str(user_email or "").strip().lower()
    tool = str(tool_key or "").strip().lower()
    if not email or "@" not in email:
        return False, "invalid_user", None
    if tool not in FREE_TOOL_KEYS:
        return False, "invalid_tool", None
    if not rate_limit_configured(settings):
        return False, "not_configured", None

    payload = {
        "p_user_email": email,
        "p_tool_key": tool,
        "p_usage_date": india_calendar_date(usage_date),
    }
    try:
        result = _rpc(settings, RPC_RESERVE_TOOL_FREE, payload)
    except (requests.RequestException, ValueError, TypeError, RuntimeError):
        return False, "unavailable", None

    if not isinstance(result, dict):
        return False, "invalid_response", None
    status = result.get("status")
    if status == "reserved" and result.get("reservation_id"):
        return True, "reserved", str(result["reservation_id"])
    if status in (
        "already_used", "in_progress", "attempt_limit_reached",
        "global_limit_reached",
    ):
        return False, status, None
    return False, "invalid_response", None


def finish_tool_free_check(user_email, settings, tool_key, reservation_id) -> bool:
    """Mark a lifetime free entitlement used only after a complete check."""
    if str(tool_key or "").strip().lower() not in FREE_TOOL_KEYS:
        return False
    payload = {
        "p_user_email": str(user_email or "").strip().lower(),
        "p_tool_key": str(tool_key).strip().lower(),
        "p_reservation_id": str(reservation_id),
    }
    try:
        return _rpc(settings, RPC_FINISH_TOOL_FREE, payload) is True
    except (requests.RequestException, ValueError, TypeError, RuntimeError):
        return False


def release_tool_free_check(user_email, settings, tool_key, reservation_id) -> bool:
    """Return the free entitlement after an exception or incomplete result."""
    if str(tool_key or "").strip().lower() not in FREE_TOOL_KEYS:
        return False
    payload = {
        "p_user_email": str(user_email or "").strip().lower(),
        "p_tool_key": str(tool_key).strip().lower(),
        "p_reservation_id": str(reservation_id),
    }
    try:
        return _rpc(settings, RPC_RELEASE_TOOL_FREE, payload) is True
    except (requests.RequestException, ValueError, TypeError, RuntimeError):
        return False
