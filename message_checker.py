"""Plain-language, on-server warning-sign review for pasted messages.

This is a simple awareness aid, not an AI classifier or proof of fraud.
Message text is not forwarded to reputation providers by this module.
"""
import re

# Recognise ordinary URLs and common shortened links even when a sender omits
# the scheme (for example, "bit.ly/abc123").
URL_PATTERN = re.compile(
    r"""(?ix)
    \b(?:https?://|www\.)[^\s<>\\"']{4,500}
    |
    \b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|cutt\.ly|is\.gd|buff\.ly|rb\.gy|shorturl\.at)
    (?:/[^\s<>\\"']{1,300})?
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

def analyse_message(message):
    """Return plain-language warning signs without making a definitive verdict."""
    text = str(message or "").strip()
    if len(text) > 12000:
        raise ValueError("Please paste a shorter message (maximum 12,000 characters).")

    urls = list(dict.fromkeys(
        match.group(0).rstrip(".,);]") for match in URL_PATTERN.finditer(text)
    ))
    signals = []
    for title, pattern, explanation in SIGNALS:
        if pattern.search(text):
            signals.append({"signal": title, "explanation": explanation})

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
        level = "No common warning signs spotted"
        summary = "This quick check did not find the warning signs it looks for. That does not prove the message is genuine or safe."

    return {
        "level": level,
        "summary": summary,
        "signals": signals,
        "links": urls,
        "message_length": len(text),
        "method": "Simple on-server pattern review; message text is not sent to GTR threat-intelligence providers.",
        "next_steps": [
            "Never share an OTP, UPI PIN, card PIN, CVV or password.",
            "Do not click unexpected links or install apps sent by an unknown person.",
            "Contact the organisation using the official app, website or a phone number you already trust.",
            "If you already shared banking details or made a payment, contact your bank immediately.",
        ],
    }
