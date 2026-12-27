"""Send a source-evidence threat alert to the signed-in user's verified email."""

from html import escape
import re

import requests

RESEND_EMAILS_ENDPOINT = "https://api.resend.com/emails"
TIMEOUT = 12
ALERTABLE_TYPES = {"ip", "url", "domain", "hash", "file"}


def email_alerts_configured(settings) -> bool:
    """Return True when email alerts are enabled and credentials are present."""
    if not hasattr(settings, "get") or settings.get("enabled") is not True:
        return False
    api_key = str(settings.get("resend_api_key") or "").strip()
    from_email = str(settings.get("from_email") or "").strip()
    return bool(api_key.startswith("re_") and from_email and "@" in from_email)


def should_send_threat_alert(result, report_complete: bool) -> bool:
    """
    Alert only on a complete IOC/file report whose evidence triage is red.
    Malware-family catalogue searches and incomplete reports never trigger alerts.
    """
    if report_complete is not True or not isinstance(result, dict):
        return False
    if result.get("type") not in ALERTABLE_TYPES:
        return False
    try:
        from risk_engine import assess_risk
        return assess_risk(result).get("label") == "Reported / suspicious"
    except (AttributeError, TypeError, ValueError):
        return False


def _email_content(result):
    indicator = str(result.get("indicator") or "Not supplied")[:500]
    indicator_type = str(result.get("type") or "unknown").upper()[:40]
    findings = result.get("findings") or []

    rows = []
    plain_rows = []
    for finding in findings[:12]:
        if not isinstance(finding, dict):
            continue
        source = str(finding.get("Source") or "Source")[:80]
        verdict = str(finding.get("Result") or "Not supplied")[:60]
        details = str(finding.get("Details") or "No additional details supplied")[:700]
        plain_rows.append(f"- {source}: {verdict} — {details}")
        rows.append(
            "<tr>"
            f'<td style="padding:10px;border-bottom:1px solid #dbe3ec;">{escape(source)}</td>'
            f'<td style="padding:10px;border-bottom:1px solid #dbe3ec;"><strong>{escape(verdict)}</strong></td>'
            f'<td style="padding:10px;border-bottom:1px solid #dbe3ec;">{escape(details)}</td>'
            "</tr>"
        )

    subject = f"GTR Threat Alert: {indicator}"[:180]
    text_body = (
        "GLOBAL THREAT RADAR — THREAT-RELATED REPORT FOUND\n\n"
        "GTR completed the investigation and one or more sources returned threat-related evidence.\n"
        "This is an intelligence alert, not proof that a device or file is infected. Review the source evidence.\n\n"
        f"Indicator: {indicator}\n"
        f"Indicator type: {indicator_type}\n"
        "Assessment: Reported / suspicious\n\n"
        "Source findings:\n"
        + ("\n".join(plain_rows) if plain_rows else "No source details were supplied.")
        + "\n\nSign in to Global Threat Radar to review the investigation."
    )

    html_body = (
        '<div style="font-family:Arial,sans-serif;color:#152238;max-width:760px;margin:auto;">'
        '<div style="background:#7f1d1d;color:#fff;padding:20px 24px;border-radius:12px 12px 0 0;">'
        '<div style="font-size:12px;letter-spacing:1.5px;font-weight:bold;">GLOBAL THREAT RADAR</div>'
        '<h1 style="font-size:24px;margin:8px 0 0;">Threat-related report found</h1>'
        "</div>"
        '<div style="border:1px solid #dbe3ec;border-top:0;padding:22px 24px;border-radius:0 0 12px 12px;">'
        '<p style="font-size:15px;line-height:1.6;">GTR completed this investigation and one or more sources '
        "returned threat-related evidence. Review the details below.</p>"
        '<p><strong>Indicator:</strong> '
        f"{escape(indicator)}</p>"
        '<p><strong>Type:</strong> '
        f"{escape(indicator_type)}</p>"
        '<p><strong>Assessment:</strong> <span style="color:#b91c1c;font-weight:bold;">Reported / suspicious</span></p>'
        '<h2 style="font-size:17px;margin-top:24px;">Source findings</h2>'
        '<table style="border-collapse:collapse;width:100%;font-size:13px;">'
        "<thead><tr>"
        '<th align="left" style="padding:10px;background:#f1f5f9;">Source</th>'
        '<th align="left" style="padding:10px;background:#f1f5f9;">Result</th>'
        '<th align="left" style="padding:10px;background:#f1f5f9;">Details</th>'
        "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
        '<p style="margin-top:22px;padding:12px;background:#fff7ed;border-left:4px solid #d97706;'
        'font-size:13px;line-height:1.55;">Important: this alert reports source evidence. It is not proof that a '
        "device or file is infected. Check the dates, source details and context before taking action.</p>"
        '<p style="font-size:12px;color:#64748b;">This alert was sent to your Google-verified GTR account email.</p>'
        "</div></div>"
    )
    return subject, text_body, html_body


def send_threat_alert(recipient, result, settings, idempotency_id) -> str:
    """
    Send an alert through Resend. Returns sent, not_configured, not_threat,
    or failed. Never raises provider errors into the investigation flow.
    """
    if not hasattr(settings, "get") or not email_alerts_configured(settings):
        return "not_configured"
    if not should_send_threat_alert(result, report_complete=True):
        return "not_threat"

    recipient = str(recipient or "").strip().lower()
    if not re.fullmatch(r"[^\\s@]+@[^\\s@]+\\.[^\\s@]+", recipient):
        return "failed"

    api_key = str(settings.get("resend_api_key")).strip()
    from_email = str(settings.get("from_email")).strip()
    subject, text_body, html_body = _email_content(result)
    key_suffix = re.sub(r"[^A-Za-z0-9_-]", "", str(idempotency_id or ""))[:100]
    if not key_suffix:
        return "failed"

    try:
        response = requests.post(
            RESEND_EMAILS_ENDPOINT,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "User-Agent": "GlobalThreatRadar/1.0",
                "Idempotency-Key": f"gtr-threat-alert-{key_suffix}",
            },
            json={
                "from": from_email,
                "to": [recipient],
                "subject": subject,
                "text": text_body,
                "html": html_body,
            },
            timeout=TIMEOUT,
        )
        response.raise_for_status()
        return "sent"
    except requests.RequestException:
        return "failed"
