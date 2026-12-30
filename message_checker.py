"""Plain-language, on-server warning-sign review for pasted messages.

This is a simple awareness aid, not an AI classifier or proof of fraud.
Message text is not forwarded to reputation providers by this module.
"""
import re

from message_risk_patterns import detect_additional_message_risks, get_additional_next_steps

# Recognise ordinary URLs and common shortened links even when a sender omits
# the scheme (for example, "bit.ly/abc123").
URL_PATTERN = re.compile(
    r"""(?ix)
    \b(?:https?://|www\.)[^\s<>\"']{4,500}
    |
    (?<![@\w])
    (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+
    (?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})
    (?:/[^\s<>\"']{1,300})?
    (?:\?[^\s<>\"']{1,200})?
    (?:\#[^\s<>\"']{1,200})?
    """
)
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly",
    "is.gd", "buff.ly", "rb.gy", "shorturl.at",
}

# A credited amount followed by ledger/withdrawal language is a common
# investment-account lure. It is a warning sign, not proof of fraud.
CREDITED_AMOUNT_PATTERN = re.compile(
    r"(?i)\b(?:credited|credit(?:ed)?|added to (?:your )?account)\b"
    r".{0,55}(?:₹|rs\.?|inr)\s*[\d,]+(?:\.\d{1,2})?"
)
LEDGER_WITHDRAWAL_PATTERN = re.compile(
    r"(?i)\b(?:ledger\s+balance|can\s+withdraw|withdrawable|"
    r"available\s+to\s+withdraw|withdraw(?:al)?\s+balance)\b"
)
CARRIER_SPAM_LABEL_PATTERN = re.compile(
    r"(?i)\b(?:airtel\s+)?warning\s*[:|\-]\s*spam\b"
)

SIGNALS = (
    (
        "Sensitive information request",
        re.compile(r"(?i)\b(otp|one[- ]time password|upi pin|pin number|cvv|card pin|bank password|net banking password|login password|share your password)\b"),
        "The message mentions an OTP, PIN, CVV or password. Never share these with anyone.",
    ),
    (
        "Urgent pressure",
        re.compile(r"(?i)\b(urgent|immediately|within\s+\d+\s*(minutes?|hours?)|act now|last warning|final notice|account.{0,20}(blocked|suspended)|will be blocked|expire today)\b"),
        "The message pressures you to act quickly. Pause and verify it independently.",
    ),
    (
        "Payment or refund request",
        re.compile(r"(?i)\b(send money|transfer (?:money|funds)|pay (?:now|immediately)|processing fee|refund (?:pending|required)|collect payment|scan (?:this )?qr|receive money|upi collect)\b"),
        "The message asks for money, a payment or a refund-related action. Verify through the official app or website.",
    ),
    (
        "Prize or unexpected reward",
        re.compile(r"(?i)\b(you have won|winner|lottery|prize money|claim your prize|free gift|cashback reward|lucky draw)\b"),
        "Unexpected prizes and rewards are commonly used as lures. Do not pay a fee to claim a prize.",
    ),
    (
        "Account or identity verification",
        re.compile(r"(?i)\b(complete kyc|update kyc|verify your (?:bank )?account|account verification|re-?activate account|kyc expires)\b"),
        "The message asks you to verify an account or complete KYC. Open the official app yourself instead of using its link.",
    ),
    (
        "Remote access or app installation",
        re.compile(r"(?i)\b(anydesk|teamviewer|quick support|remote access|screen sharing|install this app|download this apk)\b"),
        "The message mentions remote access or installing an app. Do not give a stranger access to your phone or screen.",
    ),
)

def _hostname(url):
    candidate = url if url.lower().startswith(("http://", "https://")) else "https://" + url
    match = re.match(r"(?i)^https?://([^/?#]+)", candidate)
    if not match:
        return ""
    return match.group(1).split("@")[-1].split(":")[0].strip(".").lower()

def analyse_message(message, sender_details="", source_type="Not specified"):
    """Review content risk separately from sender authenticity.

    Pasted text and user-supplied sender labels are not authenticated evidence.
    Only an independent trusted-channel verification can establish origin.
    """
    text = str(message or "").strip()
    sender_details = str(sender_details or "").strip()
    source_type = str(source_type or "Not specified").strip() or "Not specified"
    if len(text) > 12000:
        raise ValueError("Please paste a shorter message (maximum 12,000 characters).")

    urls = list(dict.fromkeys(
        match.group(0).rstrip(".,);]") for match in URL_PATTERN.finditer(text)
    ))
    signals = []
    for title, pattern, explanation in SIGNALS:
        if pattern.search(text):
            signals.append({"signal": title, "explanation": explanation})

    # Add broader context-based patterns (renewals, courier fees, job/task
    # deposits, digital arrest, UPI collect traps, extortion and more).
    additional = detect_additional_message_risks(text, urls)
    for item in additional["signals"]:
        if item["signal"] not in {existing["signal"] for existing in signals}:
            signals.append(item)
    high_risk_override = additional["high_risk"]

    credited_amount = bool(CREDITED_AMOUNT_PATTERN.search(text))
    ledger_withdrawal = bool(LEDGER_WITHDRAWAL_PATTERN.search(text))
    if credited_amount and ledger_withdrawal:
        signals.append({
            "signal": "Unexpected credit / ledger withdrawal claim",
            "explanation": (
                "The message claims money was credited and shows a ledger balance or amount "
                "available to withdraw. Unexpected trading or account credits paired with a "
                "link can be used to lure people into fake investment, broker or account pages. "
                "Check only inside the official bank or broker app, or call a number you obtain independently."
            ),
        })

    if CARRIER_SPAM_LABEL_PATTERN.search(text):
        signals.append({
            "signal": "Message marked SPAM by carrier",
            "explanation": (
                "The message text includes an Airtel-style SPAM warning label. Treat that as "
                "an additional reason for caution; the label itself does not establish who sent the message."
            ),
        })

    suspicious_shorteners = [
        url for url in urls
        if _hostname(url) in SHORTENER_DOMAINS
    ]
    if suspicious_shorteners:
        signals.append({
            "signal": "Shortened web link",
            "explanation": "A shortened link hides the final website address. Do not open it unless you can verify where it leads.",
        })

    if re.search(r"(?i)\b(click here|tap here|open the link|visit this link|claim(?:\s+(?:now|here))?)\b", text) and urls:
        signals.append({
            "signal": "Link encourages an action",
            "explanation": "The message encourages you to open a link or claim something. Visit the organisation's official website or app yourself instead.",
        })

    signal_names = {item["signal"] for item in signals}
    financial_link_lure = (
        "Unexpected credit / ledger withdrawal claim" in signal_names
        and "Shortened web link" in signal_names
    )
    if "Sensitive information request" in signal_names:
        level = "High caution"
        summary = "This message asks for sensitive information. Treat it as unsafe until you have verified it independently."
    elif high_risk_override:
        level = "High caution"
        lead_signal = additional["signals"][0]["signal"] if additional["signals"] else "a high-risk pattern"
        summary = (
            f"This message contains a high-risk warning pattern: {lead_signal}. "
            "Do not use its links, approve payments or share information. Verify through the official app or a contact you find independently."
        )
    elif financial_link_lure:
        level = "High caution"
        summary = (
            "This message combines an unexpected credit/withdrawal claim with a shortened link. "
            "Do not use the link; check your account only through its official app or a contact you find independently."
        )
    elif len(signals) >= 2:
        level = "Caution advised"
        summary = "Several common warning signs are present. Do not act on the message until you verify it independently."
    elif signals:
        level = "Check before acting"
        summary = "We found a warning sign worth checking. This alone does not prove the message is a scam."
    else:
        level = "Unverified — sender not authenticated"
        summary = (
            "No known scam pattern was matched in the wording, but GTR has not authenticated "
            "who sent this message. Treat it as unverified. Do not follow links, pay, or share "
            "information until you confirm the request through an official channel you open yourself."
        )

    # Build a customer-facing intelligence summary from the pasted text only.
    # Do not claim to have authenticated the sender or expanded any shortened URL.
    money_pattern = re.compile(r"(?i)(₹|rs\.?|inr)\s*([\d,]+(?:\s*\.\s*\d{1,2})?)")
    financial_values = []
    for match in money_pattern.finditer(text):
        raw_number = re.sub(r"\s+", "", match.group(2)).replace(",", "")
        try:
            amount = float(raw_number)
        except ValueError:
            continue
        context = text[max(0, match.start() - 72):match.start()].lower()
        label_markers = [
            (r"credited|credit", "Claimed credit"),
            (r"ledger\s+balance", "Stated ledger balance"),
            (r"withdraw", "Stated withdrawable amount"),
        ]
        nearest_marker = None
        for marker_pattern, marker_label in label_markers:
            for marker_match in re.finditer(marker_pattern, context):
                if nearest_marker is None or marker_match.end() > nearest_marker[0]:
                    nearest_marker = (marker_match.end(), marker_label)
        label = nearest_marker[1] if nearest_marker else "Other stated amount"
        financial_values.append({
            "label": label,
            "amount": amount,
            "display": f"₹{amount:,.2f}",
        })

    account_match = re.search(r"(?i)\bA/C\s*[:#-]?\s*([A-Z0-9]{5,})", text)
    masked_account = None
    if account_match:
        account_value = account_match.group(1)
        masked_account = "••••" + account_value[-4:]

    named_entities = []
    if re.search(r"(?i)arham\s*shares", text):
        named_entities.append({
            "name": "Arham Shares",
            "status": "Name mentioned in message only; sender affiliation not verified",
        })

    has_broker_terms = bool(re.search(
        r"(?i)\b(ledger|margin|cf\s*position|position|withdrawable|surplus|trading|demat|shares)\b",
        text,
    ))
    if has_broker_terms:
        message_type = "Brokerage / trading-account ledger or margin notification (inferred)"
    elif additional["category"] != "General message (category inferred)":
        message_type = additional["category"] + " (inferred from wording)"
    elif re.search(r"(?i)\b(bank|account|credited|balance|withdraw)\b", text):
        message_type = "Financial account notification (inferred)"
    else:
        message_type = "General SMS / message (category inferred from wording)"

    if urls and suspicious_shorteners:
        link_type = "Shortened URL detected"
        link_summary = "The pasted message contains a shortened link. Its final destination has not been expanded or visited by GTR."
    elif urls:
        link_type = "Website link detected"
        link_summary = "A website address was found in the message. The destination has not been visited as part of this message-text review."
    else:
        link_type = "No web link detected"
        link_summary = "No URL was extracted from the pasted text."

    has_claim_language = bool(re.search(r"(?i)\b(claim|withdraw|release|surplus)\b", text))
    if has_claim_language and urls:
        apparent_intent = "The message appears to direct the recipient to use a link to claim, access or withdraw a stated amount."
    elif has_claim_language:
        apparent_intent = "The message refers to claiming or withdrawing funds, but no link was extracted."
    else:
        apparent_intent = "The message purpose is not clear from the pasted text alone."

    format_description = "Compact SMS-style financial notification" if has_broker_terms and financial_values else "Text message / notification format"
    if CARRIER_SPAM_LABEL_PATTERN.search(text):
        format_description += " with a SPAM warning label included in the pasted text"

    report = {
        "message_type": message_type,
        "format": format_description,
        "apparent_intent": apparent_intent,
        "masked_account_reference": masked_account,
        "financial_values": financial_values,
        "named_entities": named_entities,
        "carrier_spam_label_in_text": bool(CARRIER_SPAM_LABEL_PATTERN.search(text)),
        "link_type": link_type,
        "link_summary": link_summary,
        "origin_status": (
            "NOT AUTHENTICATED. A pasted message body cannot prove who sent it. "
            + (
                "Sender details were supplied as text, but GTR has not independently verified them."
                if sender_details else
                "No original sender ID, phone number, email header or account metadata was supplied."
            )
        ),
        "sender_details_supplied": bool(sender_details),
        "source_type_reported_by_user": source_type,
        "verification_gaps": [
            (
                "Sender details were not supplied. Paste the sender ID, number or email address shown in the original app if you want GTR to inspect those clues."
                if not sender_details else
                "Sender details were supplied, but copied or typed sender details can be spoofed and have not been authenticated."
            ),
            "A brand name, logo-like wording, account number, signature or professional language inside a message is not proof of who sent it.",
            "The actual SMS sender route, email authentication headers, WhatsApp account ownership and original delivery metadata are not available in pasted text.",
            "Any website or email domain has not been independently matched against the organisation's official domain in this text-only review.",
            "The shortened or ordinary link destination has not been opened, expanded or checked in this report.",
        ],
        "authenticity_assessment": {
            "status": "NOT AUTHENTICATED",
            "source_type": source_type,
            "sender_details_supplied": bool(sender_details),
            "basis": (
                "Sender details were included, but their ownership and authenticity were not independently checked."
                if sender_details else
                "No original sender details were included with the pasted message."
            ),
            "important_note": (
                "This is not a finding that the message is fraudulent. It means GTR has no verified evidence "
                "to establish the sender's identity. A message must not be treated as genuine on wording alone."
            ),
        },
        "assessment_basis": [
            "Financial credit and ledger / withdrawal language appear together." if credited_amount and ledger_withdrawal else "Financial terminology was reviewed for context.",
            "A shortened link appears in the pasted message." if suspicious_shorteners else "No known URL shortener was identified.",
            "A SPAM warning label appears in the pasted text." if CARRIER_SPAM_LABEL_PATTERN.search(text) else "No carrier SPAM label was detected in the pasted text.",
        ] + [f"Additional warning pattern: {item['signal']}." for item in additional["signals"]],
        "risk_categories": (
            [] if additional["category"] == "General message (category inferred)"
            else [additional["category"]]
        ),
        "detection_limitations": (
            "Pattern-based awareness check only. It cannot identify every scam, authenticate the sender from pasted text, "
            "or prove that a message without content warnings is safe."
        ),
    }

    if financial_link_lure:
        next_steps = [
            "Do not open or use the shortened link. Do not enter trading credentials, OTPs, passwords or payment details there.",
            "Open the broker's official app or type its known official website address yourself. Check the ledger and withdrawable balance inside the authenticated account.",
            "If you do not have an account with the named broker, treat the message as unsolicited and do not respond.",
            "Contact the broker using contact details from its official website or your account documents—not the SMS.",
            "If you entered credentials or shared an OTP, contact the broker and your bank immediately, change affected passwords and report the incident.",
        ]
    elif high_risk_override:
        next_steps = get_additional_next_steps(text)
    else:
        next_steps = [
            "Treat the sender as unverified. A name, logo, account reference or signature in the message is not proof.",
            "Do not click a link, pay money or share an OTP, PIN, password, CVV or identity document.",
            "Open the organisation's official app yourself or contact it using details from its official website or your account documents.",
            "If the message claims an account event or payment, check it inside the authenticated official app rather than through the message.",
        ]

    return {
        "level": level,
        "summary": summary,
        "signals": signals,
        "authenticity": report["authenticity_assessment"],
        "links": urls,
        "message_length": len(text),
        "method": "On-server pattern analysis of the pasted message and optional sender details. Neither is sent to GTR threat-intelligence providers.",
        "report": report,
        "next_steps": next_steps,
    }
