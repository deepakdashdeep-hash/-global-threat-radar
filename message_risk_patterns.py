"""Broader local pattern coverage for consumer scam and message-risk triage.

This module deliberately performs no network requests and does not authenticate senders,
resolve links, or make a definitive fraud determination. Rules are explainable warning
signals; they are not an exhaustive classifier.
"""
import re


RULES = (
    (
        "Digital-arrest or law-enforcement impersonation",
        re.compile(
            r"(?i)\b(digital\s+arrest|virtual\s+arrest|police\s+verification|"
            r"cb[i]|ed\s+department|narcotics|customs\s+officer|court\s+notice|"
            r"arrest\s+warrant|money\s+laundering\s+case)\b"
            r".{0,180}\b(arrest|detain|case|investigation|transfer|pay|deposit|"
            r"settle|verify|do not disconnect|stay on video)\b"
            r"|\b(digital\s+arrest|virtual\s+arrest)\b"
        ),
        "The message uses law-enforcement or investigation language, including a possible digital-arrest threat. Do not transfer money or stay on a forced video call; verify through an independently found official channel.",
        "Government / law-enforcement threat",
    ),
    (
        "Extortion or sextortion threat",
        re.compile(
            r"(?i)\b(sextortion|blackmail|extort(?:ion)?|leak(?:ing)? your "
            r"(?:private )?(?:photos|pictures|videos|images)|publish your private|"
            r"send money or i will|pay or we will expose|share your intimate)\b"
        ),
        "The message threatens exposure, blackmail or publication of private material. Do not pay or send more material; preserve evidence and seek help through trusted channels.",
        "Extortion / blackmail",
    ),
    (
        "Job or task offer with an upfront-payment pattern",
        re.compile(
            r"(?i)\b(job|work from home|part[- ]?time work|captcha|data entry|"
            r"online task|like and subscribe|rating task|review task|"
            r"telegram task|daily task)\b"
            r".{0,220}\b(registration fee|joining fee|training fee|security deposit|"
            r"recharge|top.?up|pay first|deposit first|membership fee|"
            r"unlock withdrawal|withdrawal fee|penalty|task wallet)\b"
            r"|\b(registration fee|joining fee|training fee|security deposit|"
            r"unlock withdrawal|task wallet)\b.{0,180}\b(job|task|earning|salary|"
            r"commission|work from home|captcha)\b"
        ),
        "The opportunity appears to combine work or task earnings with an advance fee, deposit or payment to unlock a payout. Genuine employers do not normally require workers to deposit money to release wages.",
        "Job / task / work-from-home offer",
    ),
    (
        "Investment or crypto guaranteed-return promise",
        re.compile(
            r"(?i)\b(guaranteed returns?|assured returns?|risk[- ]free returns?|"
            r"double your money|triple your money|daily profit|fixed daily income|"
            r"100\s*%\s*(?:profit|return)|sure.?shot tips|crypto signals|"
            r"recover your trading loss|vip trading group|"
            r"investment plan)\b"
        ),
        "The message promises unusually certain or high investment returns. Treat guaranteed-profit claims and pressure to transfer funds as serious warning signs; verify registrations independently.",
        "Investment / crypto promotion",
    ),
    (
        "Loan offer with an advance-fee pattern",
        re.compile(
            r"(?i)\b(instant loan|pre[- ]?approved loan|loan approved|"
            r"credit limit increase|personal loan|business loan)\b"
            r".{0,220}\b(processing fee|insurance fee|file charge|release fee|"
            r"gst fee|advance payment|pay first|security deposit|"
            r"verification fee)\b"
            r"|\b(processing fee|release fee|insurance fee)\b.{0,160}\b(loan|"
            r"credit limit|sanction letter)\b"
        ),
        "The loan message appears to request an advance fee or payment before releasing funds. Verify the lender using the regulator's or lender's independently located official details.",
        "Loan / credit offer",
    ),
    (
        "Courier, parcel or customs-fee request",
        re.compile(
            r"(?i)\b(parcel|courier|shipment|package|consignment|delivery)\b"
            r".{0,180}\b(held|stuck|customs|undelivered|address issue|"
            r"redelivery|re.?deliver|clearance|seized|restricted item|"
            r"pay|fee|duty|charge)\b"
            r"|\b(customs duty|redelivery fee|delivery fee|parcel held)\b"
        ),
        "The message refers to a parcel or delivery problem and may be steering you to pay a fee or provide details. Check tracking only in the courier's official app or website.",
        "Courier / parcel notification",
    ),
    (
        "Utility disconnection or penalty threat",
        re.compile(
            r"(?i)\b(electricity|power supply| बिजली|gas connection|water connection|"
            r"utility bill|electric meter|prepaid meter)\b"
            r".{0,180}\b(disconnect(?:ion)?|cut off|suspend|last date|"
            r"bill overdue|pay immediately|line will be)\b"
        ),
        "The message threatens interruption of an essential service. Do not use a payment link or number in the message; confirm the bill inside the provider's official app or portal.",
        "Utility bill / disconnection threat",
    ),
    (
        "Traffic fine, e-challan or FASTag payment lure",
        re.compile(
            r"(?i)\b(e[- ]?challan|traffic challan|traffic fine|fastag|"
            r"toll violation|vehicle fine|parking fine)\b"
            r".{0,180}\b(pay|pending|overdue|blocked|suspended|penalty|"
            r"verify|update|clear)\b"
        ),
        "The message claims a vehicle fine, toll or FASTag problem. Verify it on the official government or issuer portal rather than a message link.",
        "Traffic / FASTag / e-challan",
    ),
    (
        "SIM, mobile-number or telecom-KYC threat",
        re.compile(
            r"(?i)\b(sim|mobile number|phone number|esim|telecom)\b"
            r".{0,160}\b(block(?:ed)?|deactivat(?:ed|ion)|disconnected|"
            r"expire|kyc|verification|port(?:ing)?)\b"
            r"|\b(sim swap|sim replacement|number will be blocked)\b"
        ),
        "The message warns about a SIM or mobile-number problem. Do not share OTPs or identity documents through its link; contact the operator through its official app or published support channel.",
        "SIM / telecom account warning",
    ),
    (
        "Social-media account takeover or verification lure",
        re.compile(
            r"(?i)\b(instagram|facebook|whatsapp|telegram|social media|"
            r"blue tick|verified badge|creator account)\b"
            r".{0,180}\b(suspended|disabled|copyright|violation|appeal|"
            r"verify|verification|unusual login|locked|blue tick|"
            r"account recovery)\b"
        ),
        "The message may be trying to take over a social-media account or misuse a verification/appeal process. Open the platform's official app directly and review its in-app security notices.",
        "Social-media account warning",
    ),
    (
        "Marketplace buyer, seller or payment-release trap",
        re.compile(
            r"(?i)\b(olx|marketplace|buyer|seller|customer|delivery partner|"
            r"courier pickup)\b"
            r".{0,220}\b(scan (?:the )?qr|receive payment|collect request|"
            r"payment release|refund process|pay advance|send otp|"
            r"upi pin|delivery confirmation)\b"
        ),
        "The message resembles a marketplace payment or collection flow. You do not need to enter a UPI PIN or approve a collect request to receive money.",
        "Marketplace transaction",
    ),
    (
        "Romance, family-emergency or trusted-contact money pressure",
        re.compile(
            r"(?i)\b(loved one|family member|son|daughter|relative|"
            r"boyfriend|girlfriend|fianc[eé]|online friend)\b"
            r".{0,180}\b(accident|hospital|arrested|detained|emergency|"
            r"urgent help|stranded|send money|transfer money|bail|"
            r"medical bill)\b"
        ),
        "The message uses a personal relationship or emergency to create pressure for money. Contact the person through a number you already know before taking any action.",
        "Personal emergency / relationship pressure",
    ),
    (
        "Fake customer-care or support contact",
        re.compile(
            r"(?i)\b(customer care|customer support|helpline|toll[- ]?free|"
            r"technical support|bank support)\b"
            r".{0,180}\b(call|contact|whatsapp|message|share|send|"
            r"install|download|refund|reverse|resolve)\b"
        ),
        "The message asks you to contact a support number or account supplied in the message. Search for the organisation's official contact details independently; fake support agents may request remote access or payment details.",
        "Customer-care / support impersonation",
    ),
    (
        "Business invoice or bank-account-change request",
        re.compile(
            r"(?i)\b(invoice|vendor|supplier|payment advice|remittance|"
            r"bank details|account details)\b"
            r".{0,200}\b(changed|updated|new account|different account|"
            r"new beneficiary|urgent payment|wire transfer|transfer today)\b"
        ),
        "The message may be attempting invoice diversion or a change-of-bank-details scam. Confirm any account change using a previously known contact, not the details in the message.",
        "Invoice / business-payment diversion",
    ),
    (
        "Unexpected attachment or app-install instruction",
        re.compile(
            r"(?i)\b(download|install|open|enable)\b.{0,100}\b("
            r"apk|application|app|attachment|document|html file|"
            r"macro|anydesk|teamviewer|quick.?support)\b"
            r"|\b(apk file|unknown attachment|enable macros|"
            r"install this application)\b"
        ),
        "The message asks you to install an app, open an unexpected attachment or enable active content. Do not install files or grant permissions from an unverified sender.",
        "Attachment / app-install instruction",
    ),
    (
        "Identity-document collection through a message",
        re.compile(
            r"(?i)\b(aadhaar|pan card|passport|driving licence|"
            r"identity proof|id proof|date of birth)\b"
            r".{0,160}\b(upload|send|share|submit|verify|update|"
            r"link|document|photo|scan)\b"
        ),
        "The message asks for identity-document details or images. Share them only through a verified official service when you have independently confirmed the need.",
        "Identity-document request",
    ),
    (
        "Matrimonial or investment relationship approach",
        re.compile(
            r"(?i)\b(matrimonial|marriage proposal|dating app|new online friend|"
            r"newly met|relationship)\b"
            r".{0,220}\b(crypto|trading|investment|profit|returns|"
            r"deposit|wallet|transfer|send money)\b"
        ),
        "The message mixes a personal or matrimonial connection with investment or money-transfer requests. Be cautious of relationship-based investment approaches and verify independently.",
        "Relationship-based investment approach",
    ),
)


def detect_additional_message_risks(message, urls=None):
    """Return explainable warning signals and context flags for consumer messages."""
    text = str(message or "")
    found = []
    seen = set()

    def add(title, explanation):
        if title not in seen:
            found.append({"signal": title, "explanation": explanation})
            seen.add(title)

    for title, pattern, explanation, _category in RULES:
        if pattern.search(text):
            add(title, explanation)

    has_url = bool(urls)
    money = bool(re.search(r"(?i)(?:₹|rs\.?|inr|\$|usd|eur|gbp)\s*[\d,]+", text))
    renewal_or_transaction = bool(re.search(
        r"(?i)\b(account|subscription|membership|plan|service|card|"
        r"wallet|payment|transaction)\b.{0,100}\b(renew(?:ed|al)?|"
        r"charged|debited|deducted|payment successful|auto.?renewed|"
        r"activated|purchase successful)\b"
        r"|\b(renew(?:ed|al)?|charged|debited|deducted|"
        r"payment successful|auto.?renewed)\b.{0,100}\b(account|"
        r"subscription|membership|plan|service|card|wallet)\b",
        text,
    ))
    claim_or_action = bool(re.search(
        r"(?i)\b(claim|claim now|refund|reverse|cancel|dispute|"
        r"recover|release|activate|verify|confirm|click|tap|open link)\b",
        text,
    ))
    if has_url and renewal_or_transaction and money and claim_or_action:
        add(
            "Unexpected charge or renewal with a claim/refund link",
            "The message combines an account, subscription or service renewal/charge, a stated amount and a link-based claim or action. This is a strong warning pattern for fake renewal, unauthorised-charge and refund scams. Do not use the link; check the account in the official app.",
        )

    financial_action = bool(re.search(
        r"(?i)\b(pay|payment|transfer|send money|refund|claim|"
        r"credited|debit(?:ed)?|charged|renew(?:ed|al)?|"
        r"withdraw|bank|account|upi|wallet)\b", text
    ))
    link_action = bool(re.search(
        r"(?i)\b(click|tap|visit|open|claim|verify|update|confirm|"
        r"cancel|refund|track|pay|complete|login|log in)\b", text
    ))
    if has_url and financial_action and link_action:
        add(
            "Financial or account action directed through a link",
            "The message combines a financial/account topic with an instruction to act through a website link. The destination has not been checked or authenticated by this text-only review.",
        )

    # UPI collect requests are different from receiving money. A PIN or approval
    # prompt in a supposed incoming-payment flow is particularly important.
    upi_collect = bool(re.search(
        r"(?i)\b(upi collect|collect request|request money|"
        r"approve (?:the )?upi|accept payment request|scan (?:the )?qr "
        r"to receive|enter (?:your )?upi pin to receive)\b", text
    ))
    if upi_collect:
        add(
            "UPI collect request or QR-based payment instruction",
            "A UPI collect request or QR instruction can make you pay someone rather than receive money. Never enter your UPI PIN to receive funds; approve only payments you intentionally initiated.",
        )

    payment_to_receive = bool(re.search(
        r"(?i)\b(enter|share|confirm|type)\b.{0,50}\b(upi pin|pin)\b"
        r".{0,60}\b(receive|get|accept)\b"
        r"|\b(scan (?:the )?qr)\b.{0,100}\b(receive|get money|cashback)\b",
        text,
    ))
    if payment_to_receive:
        add(
            "PIN or QR instruction framed as receiving money",
            "A UPI PIN authorises a payment; it is not required to receive money. Do not follow a QR or PIN instruction described as a way to collect funds.",
        )

    high_risk = bool(
        re.search(r"(?i)\b(digital arrest|virtual arrest|sextortion|blackmail|"
                      r"leak(?:ing)? your (?:private )?(?:photos|pictures|videos|images)|"
                      r"publish your private|pay or we will expose)\b", text)
        or (has_url and renewal_or_transaction and money and claim_or_action)
        or upi_collect
        or payment_to_receive
        or (
            re.search(r"(?i)\b(otp|one[- ]time password|upi pin|cvv|card pin|"
                      r"net banking password|bank password)\b", text)
            and re.search(r"(?i)\b(share|send|reply|enter|provide|tell|confirm)\b", text)
        )
        or (
            re.search(r"(?i)\b(job|captcha|task|work from home|loan)\b", text)
            and re.search(r"(?i)\b(registration fee|joining fee|training fee|"
                          r"processing fee|security deposit|unlock withdrawal|"
                          r"pay first|deposit first)\b", text)
        )
        or (
            re.search(r"(?i)\b(guaranteed returns?|double your money|"
                      r"daily profit|risk[- ]free returns?)\b", text)
            and re.search(r"(?i)\b(transfer|deposit|send money|wallet|upi)\b", text)
        )
    )

    category = "General message (category inferred)"
    for _title, pattern, _explanation, rule_category in RULES:
        if pattern.search(text):
            category = rule_category
            break
    if category == "General message (category inferred)":
        if re.search(r"(?i)\b(renewed|renewal|subscription|membership|charged|debited|"
                     r"refund|claim|payment)\b", text):
            category = "Account / payment / renewal message"
        elif re.search(r"(?i)\b(bank|account|upi|card|wallet|transaction|credited|"
                       r"withdraw)\b", text):
            category = "Financial account message"
        elif re.search(r"(?i)\b(verify|login|password|otp|suspended|blocked)\b", text):
            category = "Account-security message"

    return {
        "signals": found,
        "high_risk": high_risk,
        "category": category,
    }


def get_additional_next_steps(message):
    """Select brief, safe action guidance based on the detected message context."""
    text = str(message or "")
    if re.search(r"(?i)\b(digital arrest|virtual arrest|police|cb[i]|ed department|"
                 r"arrest warrant)\b", text):
        return [
            "Do not transfer money, share documents or remain on a forced video call.",
            "End the contact and verify any claimed case with the relevant agency using an official number found independently.",
            "Tell a trusted family member or friend what happened; do not keep the demand secret.",
            "If money has been transferred, contact your bank immediately and report the incident at cybercrime.gov.in or call 1930 in India.",
        ]
    if re.search(r"(?i)\b(sextortion|blackmail|leak your photos|publish your private)\b", text):
        return [
            "Do not pay, send more images or follow threats.",
            "Preserve messages, account details and payment demands; do not delete evidence.",
            "Block and report the account after preserving evidence, and seek help from a trusted person or the appropriate authorities.",
            "If money has been sent in India, contact your bank immediately and report it at cybercrime.gov.in or call 1930.",
        ]
    if re.search(r"(?i)\b(renewed|renewal|subscription|membership|charged|debited|"
                 r"payment successful|refund|claim)\b", text):
        return [
            "Do not click the message link or call a number supplied in it.",
            "Open the relevant bank, card, subscription or service app yourself and check whether the charge or renewal actually exists.",
            "Use the official app or a number printed on your card/account documents to dispute an unauthorised charge.",
            "If you entered credentials, shared an OTP or authorised a payment, contact your bank immediately.",
        ]
    if re.search(r"(?i)\b(job|captcha|task|work from home|joining fee|"
                 r"registration fee|training fee|unlock withdrawal)\b", text):
        return [
            "Do not pay a registration, training, recharge, penalty or withdrawal fee to obtain a job or release earnings.",
            "Do not share identity or banking documents until the employer and role are independently verified.",
            "Search for the organisation using contact details that are not supplied in the message.",
            "If you have paid, contact your bank/payment provider immediately.",
        ]
    if re.search(r"(?i)\b(upi|qr|collect request|request money)\b", text):
        return [
            "Do not approve an unexpected UPI collect request or scan a QR code to receive money.",
            "Never enter a UPI PIN to receive funds; entering it authorises a payment.",
            "Check the payee name and amount in your own UPI app before authorising any payment.",
            "If you approved a fraudulent payment, contact your bank immediately and call 1930 in India.",
        ]
    return [
        "Do not click unexpected links, open unknown attachments or install apps from the message.",
        "Do not share OTPs, PINs, passwords, CVV, identity documents or remote access.",
        "Verify the request using the organisation's official app, website or a contact you find independently.",
        "If you have lost money or shared financial credentials in India, contact your bank immediately and report at cybercrime.gov.in or call 1930.",
    ]
