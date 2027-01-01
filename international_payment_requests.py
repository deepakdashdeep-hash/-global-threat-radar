"""Store and manage international GTR payment enquiries in Supabase.

Requests are enquiries only. They do not create a payment, subscription or paid access.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import requests

from security_utils import is_supabase_service_key

TIMEOUT_SECONDS = 12
TABLE = "gtr_international_payment_requests"
VALID_PLANS = {"personal", "business"}
VALID_STATUSES = {"new", "payment_details_sent", "paid", "closed"}


class InternationalPaymentRequestError(RuntimeError):
    """Safe-to-display international payment enquiry error."""


def _supabase_settings(settings: Any) -> tuple[str, str]:
    try:
        quota = settings.get("rate_limit", {})
    except Exception:
        quota = {}
    if not hasattr(quota, "get"):
        quota = {}
    project_url = str(quota.get("supabase_url") or "").strip().rstrip("/")
    secret_key = str(quota.get("secret_key") or "").strip()
    if not project_url.startswith("https://") or not is_supabase_service_key(secret_key):
        raise InternationalPaymentRequestError(
            "International enquiries need a valid server-side Supabase service-role key. "
            "The public anon/publishable key cannot be used for database administration."
        )
    return project_url, secret_key


def _request(settings: Any, method: str, *, params: dict | None = None,
             payload: dict | None = None, prefer: str | None = None):
    project_url, secret_key = _supabase_settings(settings)
    headers = {
        "apikey": secret_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if not secret_key.startswith("sb_secret_"):
        headers["Authorization"] = f"Bearer {secret_key}"
    if prefer:
        headers["Prefer"] = prefer
    try:
        response = requests.request(
            method=method,
            url=f"{project_url}/rest/v1/{TABLE}",
            headers=headers,
            params=params,
            json=payload,
            timeout=TIMEOUT_SECONDS,
        )
    except requests.RequestException:
        raise InternationalPaymentRequestError(
            "GTR could not reach the enquiry database. Please try again."
        ) from None
    if not response.ok:
        raise InternationalPaymentRequestError(
            "The international enquiry service is not ready. Please contact GTR support."
        )
    if response.status_code == 204 or not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        raise InternationalPaymentRequestError(
            "GTR received an unexpected response from the enquiry database."
        ) from None


def submit_payment_request(settings: Any, email: str, country: str,
                           plan_key: str, note: str = "") -> dict:
    """Create one pending international payment enquiry for a verified GTR user."""
    clean_email = str(email or "").strip().lower()
    clean_country = " ".join(str(country or "").split())[:100]
    clean_note = " ".join(str(note or "").split())[:400]
    clean_plan = str(plan_key or "").strip().lower()

    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", clean_email):
        raise InternationalPaymentRequestError("A verified Google email address is required.")
    if not clean_country:
        raise InternationalPaymentRequestError("Enter your country or region.")
    if clean_plan not in VALID_PLANS:
        raise InternationalPaymentRequestError("Choose a valid GTR plan.")

    # Avoid repeated pending requests for the same account and plan.
    existing = _request(
        settings,
        "GET",
        params={
            "select": "id,user_email,country,plan_key,note,status,created_at",
            "user_email": f"eq.{clean_email}",
            "plan_key": f"eq.{clean_plan}",
            "status": "in.(new,payment_details_sent)",
            "order": "created_at.desc",
            "limit": "1",
        },
    )
    if isinstance(existing, list) and existing:
        existing[0]["already_pending"] = True
        return existing[0]

    rows = _request(
        settings,
        "POST",
        payload={
            "user_email": clean_email,
            "country": clean_country,
            "plan_key": clean_plan,
            "note": clean_note,
            "status": "new",
        },
        prefer="return=representation",
    )
    if not isinstance(rows, list) or not rows:
        raise InternationalPaymentRequestError(
            "GTR could not confirm that your request was saved. Please try again."
        )
    rows[0]["already_pending"] = False
    return rows[0]


def get_latest_user_request(settings: Any, email: str) -> dict | None:
    clean_email = str(email or "").strip().lower()
    if not clean_email:
        return None
    rows = _request(
        settings,
        "GET",
        params={
            "select": "id,country,plan_key,status,created_at,updated_at",
            "user_email": f"eq.{clean_email}",
            "order": "created_at.desc",
            "limit": "1",
        },
    )
    return rows[0] if isinstance(rows, list) and rows else None


def list_payment_requests(settings: Any, limit: int = 50) -> list[dict]:
    safe_limit = max(1, min(int(limit), 100))
    rows = _request(
        settings,
        "GET",
        params={
            "select": "id,user_email,country,plan_key,note,status,created_at,updated_at",
            "order": "created_at.desc",
            "limit": str(safe_limit),
        },
    )
    return rows if isinstance(rows, list) else []


def update_payment_request_status(settings: Any, request_id: str, status: str) -> bool:
    clean_id = str(request_id or "").strip()
    clean_status = str(status or "").strip().lower()
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", clean_id):
        raise InternationalPaymentRequestError("Invalid enquiry reference.")
    if clean_status not in VALID_STATUSES:
        raise InternationalPaymentRequestError("Choose a valid enquiry status.")
    rows = _request(
        settings,
        "PATCH",
        params={"id": f"eq.{clean_id}"},
        payload={"status": clean_status, "updated_at": datetime.now(timezone.utc).isoformat()},
        prefer="return=representation",
    )
    return isinstance(rows, list) and bool(rows)
