"""Razorpay recurring subscriptions for Global Threat Radar.

Payment state is always fetched from Razorpay over the server-side API before
granting paid access. The browser never receives the Razorpay secret key.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4
from urllib.parse import quote

import requests

from security_utils import is_supabase_service_key


RAZORPAY_API = "https://api.razorpay.com/v1"
TIMEOUT_SECONDS = 20
BILLING_CYCLES = 120  # 10 years of monthly renewals; customers may cancel earlier.

PLANS = {
    "personal": {
        "name": "GTR Personal",
        "amount_paise": 15000,
        "display_price": "₹150/month",
        "plan_secret": "personal_plan_id",
    },
    "business": {
        "name": "GTR Business",
        "amount_paise": 150000,
        "display_price": "₹1,500/month",
        "plan_secret": "business_plan_id",
    },
}


class PaymentGatewayError(RuntimeError):
    """Safe-to-display payment setup or provider error."""


def _section(settings: Any, name: str) -> dict:
    try:
        value = settings.get(name, {})
    except Exception:
        return {}
    return value if hasattr(value, "get") else {}


def payment_configuration_status(settings: Any) -> tuple[bool, list[str]]:
    """Check required secret names without exposing their values."""
    razorpay = _section(settings, "razorpay")
    quota = _section(settings, "rate_limit")
    required = {
        "Razorpay Key ID": razorpay.get("key_id"),
        "Razorpay Key Secret": razorpay.get("key_secret"),
        "Personal monthly Plan ID": razorpay.get("personal_plan_id"),
        "Business monthly Plan ID": razorpay.get("business_plan_id"),
        "Supabase URL": quota.get("supabase_url"),
        "Valid Supabase service-role key": (
            True if is_supabase_service_key(quota.get("secret_key")) else None
        ),
    }
    missing = [label for label, value in required.items() if not str(value or "").strip()]
    return not missing, missing


def _razorpay_request(settings: Any, method: str, path: str, payload: dict | None = None) -> dict:
    razorpay = _section(settings, "razorpay")
    key_id = str(razorpay.get("key_id") or "").strip()
    key_secret = str(razorpay.get("key_secret") or "").strip()
    if not key_id or not key_secret:
        raise PaymentGatewayError("Razorpay is not configured. Ask the GTR owner to add the Razorpay API keys in Render Secret Files.")

    try:
        response = requests.request(
            method=method,
            url=f"{RAZORPAY_API}{path}",
            auth=(key_id, key_secret),
            json=payload,
            timeout=TIMEOUT_SECONDS,
        )
    except requests.RequestException:
        raise PaymentGatewayError("Could not connect to Razorpay. Please try again shortly.") from None

    try:
        data = response.json()
    except ValueError:
        data = {}

    if not response.ok:
        error = data.get("error", {}) if isinstance(data, dict) else {}
        description = str(error.get("description") or "Razorpay did not accept the request.")
        # Never echo credentials, request headers or a raw response body.
        raise PaymentGatewayError(description[:220])
    if not isinstance(data, dict):
        raise PaymentGatewayError("Razorpay returned an unexpected response.")
    return data


def _supabase_request(settings: Any, method: str, path: str, payload: dict | list | None = None, params: dict | None = None):
    quota = _section(settings, "rate_limit")
    project_url = str(quota.get("supabase_url") or "").strip().rstrip("/")
    secret_key = str(quota.get("secret_key") or "").strip()
    if not project_url.startswith("https://") or not is_supabase_service_key(secret_key):
        raise PaymentGatewayError(
            "The GTR database needs a valid server-side Supabase service-role key. "
            "Do not use the public anon/publishable key for server administration."
        )

    headers = {
        "apikey": secret_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if not secret_key.startswith("sb_secret_"):
        headers["Authorization"] = f"Bearer {secret_key}"

    try:
        response = requests.request(
            method=method,
            url=f"{project_url}/rest/v1/{path}",
            headers=headers,
            params=params,
            json=payload,
            timeout=TIMEOUT_SECONDS,
        )
    except requests.RequestException:
        raise PaymentGatewayError("Could not reach the GTR subscription database. Please try again.") from None

    if not response.ok:
        raise PaymentGatewayError(
            "The GTR billing database is not ready. Confirm the required GTR SQL migrations have been run in Supabase."
        )
    if response.status_code == 204 or not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        return None



EXPOSURE_PACKS = {
    "single": {
        "name": "One additional exposure report",
        "amount_paise": 5900,
        "credits": 1,
        "display_price": "₹59",
    },
    "triple": {
        "name": "Three additional exposure reports",
        "amount_paise": 14900,
        "credits": 3,
        "display_price": "₹149",
    },
}


def _clean_account_email(email: str) -> str:
    clean = str(email or "").strip().lower()
    if len(clean) > 254 or "@" not in clean or any(ch.isspace() for ch in clean):
        raise PaymentGatewayError("A verified Google email address is required.")
    return clean


def get_exposure_access(settings: Any, email: str) -> dict:
    """Return the account's one-time free entitlement and paid report credits."""
    clean_email = _clean_account_email(email)
    result = _supabase_request(
        settings, "POST", "rpc/gtr_get_exposure_access",
        payload={"p_user_email": clean_email},
    )
    if not isinstance(result, dict):
        raise PaymentGatewayError("GTR could not read your exposure-report balance.")
    return result


def reserve_exposure_report(settings: Any, email: str) -> dict:
    """Atomically reserve the first free report or one purchased report credit."""
    clean_email = _clean_account_email(email)
    result = _supabase_request(
        settings, "POST", "rpc/gtr_reserve_exposure_report",
        payload={"p_user_email": clean_email},
    )
    if not isinstance(result, dict):
        raise PaymentGatewayError("GTR could not reserve an exposure report. No provider search was started.")
    return result


def finish_exposure_report(settings: Any, email: str, reservation_id: str) -> bool:
    """Consume a free entitlement or paid credit after a successful provider response."""
    clean_email = _clean_account_email(email)
    result = _supabase_request(
        settings, "POST", "rpc/gtr_finish_exposure_report",
        payload={"p_user_email": clean_email, "p_reservation_id": str(reservation_id)},
    )
    return result is True


def release_exposure_report(settings: Any, email: str, reservation_id: str) -> bool:
    """Return the reserved free entitlement or credit if the provider check failed."""
    clean_email = _clean_account_email(email)
    result = _supabase_request(
        settings, "POST", "rpc/gtr_release_exposure_report",
        payload={"p_user_email": clean_email, "p_reservation_id": str(reservation_id)},
    )
    return result is True


def create_exposure_payment_link(settings: Any, email: str, pack_key: str) -> dict:
    """Create a hosted Razorpay Payment Link for a fixed report-credit pack."""
    clean_email = _clean_account_email(email)
    if pack_key not in EXPOSURE_PACKS:
        raise PaymentGatewayError("Choose a valid exposure-report pack.")
    razorpay = _section(settings, "razorpay")
    if not str(razorpay.get("key_id") or "").strip() or not str(razorpay.get("key_secret") or "").strip():
        raise PaymentGatewayError("Razorpay is not configured for one-time GTR purchases.")

    pack = EXPOSURE_PACKS[pack_key]
    reference_id = "gtrxp_" + uuid4().hex[:24]
    payload = {
        "amount": pack["amount_paise"],
        "currency": "INR",
        "accept_partial": False,
        "reference_id": reference_id,
        "description": "GTR Personal Data Exposure Report credits",
        "customer": {"email": clean_email},
        "notify": {"sms": False, "email": False},
        "reminder_enable": False,
        "notes": {
            "gtr_product": "personal_data_exposure",
            "gtr_user_email": clean_email,
            "gtr_pack_key": pack_key,
            "gtr_credit_quantity": str(pack["credits"]),
        },
    }
    remote = _razorpay_request(settings, "POST", "/payment_links", payload)
    link_id = str(remote.get("id") or "").strip()
    short_url = str(remote.get("short_url") or "").strip()
    remote_reference = str(remote.get("reference_id") or "").strip()
    try:
        remote_amount = int(remote.get("amount") or 0)
    except (TypeError, ValueError):
        remote_amount = 0
    if (
        not link_id
        or not short_url.startswith("https://")
        or remote_reference != reference_id
        or remote_amount != pack["amount_paise"]
        or str(remote.get("currency") or "").upper() != "INR"
    ):
        raise PaymentGatewayError("Razorpay returned a checkout link that did not match the requested GTR pack.")

    row = {
        "payment_link_id": link_id,
        "reference_id": reference_id,
        "user_email": clean_email,
        "pack_key": pack_key,
        "credit_quantity": pack["credits"],
        "amount_paise": pack["amount_paise"],
        "status": "created",
        "short_url": short_url,
    }
    try:
        _supabase_request(settings, "POST", "gtr_exposure_payments", payload=row)
    except PaymentGatewayError:
        # A link not recorded against its owner must not be left usable.
        try:
            _razorpay_request(settings, "POST", f"/payment_links/{quote(link_id, safe='')}/cancel")
        except PaymentGatewayError:
            pass
        raise PaymentGatewayError(
            "GTR could not save the checkout record. The payment link was cancelled where possible; no report credits were issued."
        ) from None

    return {
        "payment_link_id": link_id,
        "reference_id": reference_id,
        "short_url": short_url,
        "pack_key": pack_key,
        "credits": pack["credits"],
        "display_price": pack["display_price"],
        "status": str(remote.get("status") or "created"),
    }



def list_pending_exposure_payment_links(settings: Any, email: str) -> list[dict]:
    """Return this account's unexpired, not-yet-verified exposure payment links."""
    clean_email = _clean_account_email(email)
    rows = _supabase_request(
        settings, "GET", "gtr_exposure_payments",
        params={
            "select": "payment_link_id,pack_key,credit_quantity,amount_paise,status,short_url,created_at",
            "user_email": f"eq.{clean_email}",
            "status": "eq.created",
            "order": "created_at.desc",
            "limit": "5",
        },
    )
    if not isinstance(rows, list):
        return []
    return [
        row for row in rows
        if isinstance(row, dict)
        and str(row.get("short_url") or "").startswith("https://")
        and str(row.get("payment_link_id") or "").startswith("plink_")
    ]

def verify_exposure_payment_link(settings: Any, email: str, payment_link_id: str) -> dict:
    """Verify a Payment Link directly with Razorpay, then apply credits idempotently in Supabase."""
    clean_email = _clean_account_email(email)
    safe_link_id = str(payment_link_id or "").strip()
    if not safe_link_id.startswith("plink_") or len(safe_link_id) > 80:
        raise PaymentGatewayError("The GTR payment-link reference is invalid.")

    rows = _supabase_request(
        settings, "GET", "gtr_exposure_payments",
        params={
            "select": "payment_link_id,reference_id,user_email,pack_key,credit_quantity,amount_paise,status,short_url",
            "payment_link_id": f"eq.{safe_link_id}",
            "user_email": f"eq.{clean_email}",
            "limit": "1",
        },
    )
    if not isinstance(rows, list) or not rows:
        raise PaymentGatewayError("This payment link is not registered to the signed-in GTR account.")

    row = rows[0]
    pack_key = str(row.get("pack_key") or "")
    if pack_key not in EXPOSURE_PACKS:
        raise PaymentGatewayError("The GTR payment record has an invalid report pack.")
    pack = EXPOSURE_PACKS[pack_key]
    if int(row.get("amount_paise") or 0) != pack["amount_paise"] or int(row.get("credit_quantity") or 0) != pack["credits"]:
        raise PaymentGatewayError("The stored GTR payment amount or credit quantity did not match the published pack.")

    remote = _razorpay_request(
        settings, "GET", f"/payment_links/{quote(safe_link_id, safe='')}"
    )
    notes = remote.get("notes") if isinstance(remote.get("notes"), dict) else {}
    try:
        remote_amount = int(remote.get("amount") or 0)
        amount_paid = int(remote.get("amount_paid") or 0)
    except (TypeError, ValueError):
        raise PaymentGatewayError("Razorpay returned invalid payment amounts.") from None

    if (
        str(remote.get("id") or "") != safe_link_id
        or str(remote.get("reference_id") or "") != str(row.get("reference_id") or "")
        or str(notes.get("gtr_user_email") or "").strip().lower() != clean_email
        or str(notes.get("gtr_product") or "") != "personal_data_exposure"
        or str(notes.get("gtr_pack_key") or "") != pack_key
        or remote_amount != pack["amount_paise"]
        or str(remote.get("currency") or "").upper() != "INR"
    ):
        raise PaymentGatewayError("Razorpay's payment details did not match this GTR account and purchase.")

    remote_status = str(remote.get("status") or "").lower()
    if remote_status != "paid" or amount_paid != pack["amount_paise"]:
        return {
            "status": remote_status or "unknown",
            "credited": False,
            "credits": 0,
            "message": "Razorpay has not confirmed the full payment yet. No report credits have been added.",
        }

    result = _supabase_request(
        settings, "POST", "rpc/gtr_apply_exposure_payment",
        payload={
            "p_payment_link_id": safe_link_id,
            "p_user_email": clean_email,
            "p_amount_paise": pack["amount_paise"],
        },
    )
    if not isinstance(result, dict) or result.get("status") not in ("credited", "already_credited"):
        raise PaymentGatewayError("Payment is confirmed, but GTR could not update the report credits. Contact GTR support with your Razorpay payment-link reference.")
    return {
        "status": "paid",
        "credited": result.get("status") == "credited",
        "credits": int(result.get("credits_added") or 0),
        "balance": int(result.get("available_credits") or 0),
        "message": (
            "Payment verified and report credits added."
            if result.get("status") == "credited"
            else "This payment was already processed. Your credits have not been added twice."
        ),
    }

def _validate_plan(settings: Any, plan_key: str) -> str:
    if plan_key not in PLANS:
        raise PaymentGatewayError("Please choose a valid GTR subscription plan.")
    razorpay = _section(settings, "razorpay")
    plan_id = str(razorpay.get(PLANS[plan_key]["plan_secret"]) or "").strip()
    if not plan_id:
        raise PaymentGatewayError(f"The Razorpay {plan_key.title()} monthly Plan ID is missing from Render Secret Files.")

    plan = _razorpay_request(settings, "GET", f"/plans/{quote(plan_id, safe='')}")
    item = plan.get("item") if isinstance(plan.get("item"), dict) else {}
    amount = item.get("amount")
    currency = str(item.get("currency") or "").upper()
    period = str(plan.get("period") or "").lower()
    try:
        interval = int(plan.get("interval") or 0)
        amount = int(amount)
    except (TypeError, ValueError):
        raise PaymentGatewayError("The configured Razorpay plan could not be verified.") from None

    expected = PLANS[plan_key]
    if amount != expected["amount_paise"] or currency != "INR" or period != "monthly" or interval != 1:
        raise PaymentGatewayError(
            f"The Razorpay {plan_key.title()} Plan must be INR {expected['amount_paise'] / 100:.2f}, billed monthly."
        )
    return plan_id


def create_subscription_link(settings: Any, email: str, plan_key: str) -> dict:
    """Create a Razorpay hosted monthly subscription link for the signed-in user."""
    clean_email = str(email or "").strip().lower()
    if len(clean_email) > 254 or "@" not in clean_email:
        raise PaymentGatewayError("A verified Google email address is required for subscription checkout.")

    # Check that the server-only subscription table is reachable before
    # creating anything billable at Razorpay. This avoids orphaned links.
    _supabase_request(
        settings,
        "GET",
        "gtr_user_subscriptions",
        params={
            "select": "subscription_id",
            "user_email": f"eq.{clean_email}",
            "limit": "1",
        },
    )

    plan_id = _validate_plan(settings, plan_key)
    plan = PLANS[plan_key]
    payload = {
        "plan_id": plan_id,
        "total_count": BILLING_CYCLES,
        "quantity": 1,
        "customer_notify": 1,
        "notify_info": {"notify_email": clean_email},
        "notes": {
            "gtr_user_email": clean_email,
            "gtr_plan_key": plan_key,
            "gtr_product": "Global Threat Radar",
        },
    }
    subscription = _razorpay_request(settings, "POST", "/subscriptions", payload)
    subscription_id = str(subscription.get("id") or "").strip()
    short_url = str(subscription.get("short_url") or "").strip()
    if not subscription_id or not short_url.startswith("https://"):
        raise PaymentGatewayError("Razorpay created a subscription without a valid hosted checkout link.")

    row = {
        "user_email": clean_email,
        "subscription_id": subscription_id,
        "plan_key": plan_key,
        "razorpay_plan_id": plan_id,
        "status": str(subscription.get("status") or "created"),
        "short_url": short_url,
        "current_start": subscription.get("current_start"),
        "current_end": subscription.get("current_end"),
        "paid_count": subscription.get("paid_count", 0),
        "last_verified_at": datetime.now(timezone.utc).isoformat(),
    }
    _supabase_request(
        settings,
        "POST",
        "gtr_user_subscriptions",
        payload=row,
    )
    return {
        "subscription_id": subscription_id,
        "short_url": short_url,
        "status": row["status"],
        "plan_key": plan_key,
        "plan_name": plan["name"],
        "display_price": plan["display_price"],
    }


def _save_subscription_snapshot(settings: Any, email: str, row: dict, remote: dict) -> dict:
    notes = remote.get("notes") if isinstance(remote.get("notes"), dict) else {}
    remote_email = str(notes.get("gtr_user_email") or "").strip().lower()
    if remote_email != email:
        raise PaymentGatewayError("The subscription ownership details did not match the signed-in account.")

    status = str(remote.get("status") or "unknown").lower()
    plan_key = str(notes.get("gtr_plan_key") or row.get("plan_key") or "").lower()
    if plan_key not in PLANS:
        raise PaymentGatewayError("The subscription plan could not be verified.")

    snapshot = {
        "status": status,
        "plan_key": plan_key,
        "current_start": remote.get("current_start"),
        "current_end": remote.get("current_end"),
        "paid_count": remote.get("paid_count", 0),
        "last_verified_at": datetime.now(timezone.utc).isoformat(),
        "has_scheduled_changes": bool(remote.get("has_scheduled_changes")),
        "change_scheduled_at": remote.get("change_scheduled_at"),
    }
    subscription_id = str(row.get("subscription_id") or "")
    _supabase_request(
        settings,
        "PATCH",
        "gtr_user_subscriptions",
        payload={
            "status": status,
            "current_start": snapshot["current_start"],
            "current_end": snapshot["current_end"],
            "paid_count": snapshot["paid_count"],
            "last_verified_at": snapshot["last_verified_at"],
        },
        params={"subscription_id": f"eq.{subscription_id}"},
    )
    snapshot.update({
        "subscription_id": subscription_id,
        "short_url": row.get("short_url"),
        "plan_name": PLANS[plan_key]["name"],
        "display_price": PLANS[plan_key]["display_price"],
    })
    return snapshot


def get_user_subscription_status(settings: Any, email: str) -> dict:
    """Fetch the signed-in user's latest Razorpay subscription state from the live API."""
    clean_email = str(email or "").strip().lower()
    rows = _supabase_request(
        settings,
        "GET",
        "gtr_user_subscriptions",
        params={
            "select": "user_email,subscription_id,plan_key,razorpay_plan_id,status,short_url,created_at",
            "user_email": f"eq.{clean_email}",
            "order": "created_at.desc",
            "limit": "10",
        },
    )
    if not isinstance(rows, list) or not rows:
        return {"status": "not_subscribed", "active": False}

    latest = None
    active = None
    for row in rows:
        subscription_id = str(row.get("subscription_id") or "").strip()
        if not subscription_id or str(row.get("user_email") or "").lower() != clean_email:
            continue
        remote = _razorpay_request(settings, "GET", f"/subscriptions/{quote(subscription_id, safe='')}")
        snapshot = _save_subscription_snapshot(settings, clean_email, row, remote)
        if latest is None:
            latest = snapshot
        if snapshot["status"] == "active":
            active = snapshot
            break

    chosen = active or latest or {"status": "not_subscribed", "active": False}
    chosen["active"] = chosen.get("status") == "active"
    return chosen


def cancel_user_subscription(settings: Any, email: str, subscription_id: str) -> dict:
    """Schedule cancellation at the end of the current billing cycle."""
    clean_email = str(email or "").strip().lower()
    safe_id = str(subscription_id or "").strip()
    rows = _supabase_request(
        settings,
        "GET",
        "gtr_user_subscriptions",
        params={
            "select": "user_email,subscription_id,plan_key",
            "user_email": f"eq.{clean_email}",
            "subscription_id": f"eq.{safe_id}",
            "limit": "1",
        },
    )
    if not isinstance(rows, list) or not rows:
        raise PaymentGatewayError("No subscription belonging to this signed-in account was found.")

    remote = _razorpay_request(settings, "GET", f"/subscriptions/{quote(safe_id, safe='')}")
    notes = remote.get("notes") if isinstance(remote.get("notes"), dict) else {}
    if str(notes.get("gtr_user_email") or "").strip().lower() != clean_email:
        raise PaymentGatewayError("The subscription ownership check failed.")

    cancelled = _razorpay_request(
        settings,
        "POST",
        f"/subscriptions/{quote(safe_id, safe='')}/cancel",
        {"cancel_at_cycle_end": True},
    )
    return _save_subscription_snapshot(settings, clean_email, rows[0], cancelled)
