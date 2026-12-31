"""Explainable dark-web exposure indicators for defensive triage.

This module analyses text and public indicator strings supplied to GTR. It does
not connect to Tor, crawl onion services, search criminal forums, or verify
whether data is actually present on the dark web. Findings are indicators only.
"""
import re


RULES = (
    {
        "key": "DARK_WEB_ONION_LINK",
        "title": "Tor onion service address",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)(?:https?://)?(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion\b"
        ),
        "explanation": (
            "A .onion address is a Tor hidden-service address. This identifies an onion-service link, "
            "but does not by itself prove that the destination is criminal or unsafe."
        ),
    },
    {
        "key": "DARK_WEB_GATEWAY_LINK",
        "title": "Tor / onion gateway reference",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)\b(?:tor2web|onion\.to|onion\.ws|onion\.city|onion\.cab|onion\.link)\b"
        ),
        "explanation": (
            "The text contains a known style of onion gateway reference. The gateway and its destination "
            "have not been opened or independently checked."
        ),
    },
    {
        "key": "DARK_WEB_STOLEN_CREDENTIALS",
        "title": "Stolen credentials offered or advertised",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)\b(?:credentials?|usernames?\s+and\s+passwords?|login\s+details?)"
            r"\b.{0,100}\b(?:for\s+sale|selling|leaked|dump(?:ed)?|combo\s+list|stealer\s+logs?)\b"
            r"|\b(?:for\s+sale|selling|leaked|dump(?:ed)?|combo\s+list|stealer\s+logs?)"
            r"\b.{0,100}\b(?:credentials?|usernames?\s+and\s+passwords?|login\s+details?)\b"
        ),
        "explanation": (
            "The text appears to advertise, sell or distribute stolen account credentials. "
            "This is a strong dark-web exposure pattern, but the claimed dataset has not been verified."
        ),
    },
    {
        "key": "DARK_WEB_DATABASE_DUMP",
        "title": "Leaked database or breach dump",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)\b(?:database|customer|employee|user|member|subscriber)[\s_-]+"
            r"(?:db[\s_-]+)?(?:dump|leak|breach|exfiltrat(?:ed|ion))\b"
            r"|\b(?:customer|employee|user|member|subscriber)[\s_-]+(?:data[\s_-]+)?"
            r"(?:db|database)[\s_-]+(?:dump|leak|breach)\b"
            r"|\b(?:breach[\s_-]+dump|database[\s_-]+dump|combo[\s_-]+list|leaked[\s_-]+database)\b"
        ),
        "explanation": (
            "The wording refers to a database dump or leaked dataset. Treat the claim as unverified until "
            "a trusted breach-notification or incident-response source confirms it."
        ),
    },
    {
        "key": "DARK_WEB_RANSOMWARE_LEAK",
        "title": "Ransomware leak-site or extortion reference",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)\b(?:ransomware|double\s+extortion|leak\s+site|leak\s+portal|"
            r"data\s+exfiltrat(?:ed|ion)|stolen\s+data\s+publish(?:ed)?|"
            r"victim\s+portal)\b"
            r".{0,140}\b(?:leak|publish|release|stolen|expos(?:e|ed)|payment|ransom|"
            r"deadline|countdown|data)\b"
            r"|\b(?:leak\s+site|double\s+extortion|data\s+exfiltrat(?:ed|ion)|"
            r"ransomware\s+group)\b"
        ),
        "explanation": (
            "The message resembles ransomware-group data-leak or extortion language. This does not establish "
            "that a named organisation was breached; verify through the organisation and trusted incident sources."
        ),
    },
    {
        "key": "DARK_WEB_INITIAL_ACCESS_BROKER",
        "title": "Initial-access or remote-access sale",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)\b(?:initial\s+access|RDP|VPN|SSH|Citrix|Fortinet)\b"
            r".{0,100}\b(?:access\s+for\s+sale|foothold|broker|corporate\s+access|"
            r"admin\s+access|company\s+network)\b"
            r"|\b(?:access\s+broker|initial\s+access\s+broker)\b"
        ),
        "explanation": (
            "The wording resembles advertisements for access to a company's network or remote-access services. "
            "It is a strong threat-intelligence indicator, not proof that access works."
        ),
    },
    {
        "key": "DARK_WEB_INFOSTEALER_LOGS",
        "title": "Infostealer logs or stolen session data",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)\b(?:infostealer|stealer\s+logs?|browser\s+cookies?|session\s+cookies?|"
            r"session\s+tokens?|password\s+logs?)\b"
            r".{0,120}\b(?:for\s+sale|logs?|dump|leaked|stolen|shop|market|combo)\b"
            r"|\b(?:redline|raccoon|vidar|lumma)\s+(?:stealer\s+)?logs?\b"
        ),
        "explanation": (
            "The text refers to stolen browser credentials, session cookies or infostealer logs. "
            "Affected users should change exposed passwords from a trusted device and revoke active sessions."
        ),
    },
    {
        "key": "DARK_WEB_PII_EXPOSURE",
        "title": "Personal or financial data offered as a leak",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)\b(?:Aadhaar|Aadhar|PAN\s+card|passport|driving\s+licen[cs]e|"
            r"bank\s+account|credit\s+card|debit\s+card|CVV|UPI\s+details?|"
            r"phone\s+numbers?|email\s+addresses?)\b"
            r".{0,120}\b(?:leak(?:ed)?|dump|database|for\s+sale|selling|exposed|stolen)\b"
            r"|\b(?:leak(?:ed)?|dump|database|for\s+sale|selling|exposed|stolen)\b"
            r".{0,120}\b(?:Aadhaar|Aadhar|PAN\s+card|passport|driving\s+licen[cs]e|"
            r"bank\s+account|credit\s+card|debit\s+card|CVV|UPI\s+details?)\b"
        ),
        "explanation": (
            "The wording combines personal or financial identifiers with a leak, sale or stolen-data claim. "
            "Do not paste actual credentials, full card numbers, Aadhaar numbers or other sensitive data into GTR."
        ),
    },
    {
        "key": "DARK_WEB_MARKETPLACE_SALE",
        "title": "Dark-web marketplace or stolen-data sale",
        "strength": "Strong",
        "pattern": re.compile(
            r"(?i)\b(?:dark\s+web|darknet|onion\s+market(?:place)?|tor\s+market(?:place)?)\b"
            r".{0,150}\b(?:stolen|leaked|credentials?|database|dump|carding|"
            r"personal\s+data|access\s+for\s+sale|malware|exploit|botnet)\b"
            r"|\b(?:stolen|leaked|credentials?|database\s+dump|carding|"
            r"personal\s+data|access\s+for\s+sale|malware|exploit|botnet)\b"
            r".{0,150}\b(?:dark\s+web|darknet|onion\s+market(?:place)?|tor\s+market(?:place)?)\b"
        ),
        "explanation": (
            "The text explicitly connects a dark-web or onion marketplace with stolen data, credentials, "
            "malware or illicit access. The claim and marketplace are not independently verified."
        ),
    },
)

MENTION_ONLY = re.compile(r"(?i)\b(?:dark\s+web|darknet|deep\s+web|tor\s+network)\b")


def assess_dark_web_indicators(text, source_findings=None):
    """Return structured, non-forensic dark-web indicators found in supplied text."""
    supplied = str(text or "")
    signals = []
    seen = set()

    for rule in RULES:
        if rule["pattern"].search(supplied):
            signals.append({
                "key": rule["key"],
                "title": rule["title"],
                "strength": rule["strength"],
                "explanation": rule["explanation"],
            })
            seen.add(rule["key"])

    # Only an explicit matching result from a source actually named as a dark-web
    # intelligence provider may create a provider-source key. Existing GTR providers
    # do not currently include a live dark-web monitoring feed.
    provider_matches = []
    for finding in source_findings or []:
        if not isinstance(finding, dict):
            continue
        source = str(finding.get("Source") or "")
        result = str(finding.get("Result") or "")
        if re.search(r"(?i)dark[\s_-]*web", source) and result in ("Match", "Report found"):
            provider_matches.append(source)
    if provider_matches:
        signals.append({
            "key": "DARK_WEB_PROVIDER_MATCH",
            "title": "Dark-web intelligence provider returned a match",
            "strength": "Provider-reported",
            "explanation": (
                "An explicitly named dark-web intelligence source returned a match. Review that provider's "
                "record and date; GTR does not independently validate the provider's underlying collection."
            ),
        })

    mention_only = bool(MENTION_ONLY.search(supplied)) and not signals
    if signals:
        status = "POTENTIAL DARK-WEB INDICATORS"
        level = "warning"
    elif mention_only:
        status = "DARK-WEB TERM MENTIONED — NO STRONG INDICATOR"
        level = "info"
    else:
        status = "NO DARK-WEB INDICATOR FOUND IN SUPPLIED TEXT"
        level = "neutral"

    return {
        "status": status,
        "level": level,
        "signals": signals,
        "signal_keys": [item["key"] for item in signals],
        "mention_only": mention_only,
        "live_dark_web_feed_configured": False,
        "verification": (
            "Text indicators only. GTR has no live dark-web monitoring/search feed connected, "
            "so this is not confirmation that content was found on the dark web."
        ),
    }


def assess_dark_web_record(result):
    """Apply cautious dark-web checks to public indicator text and provider fields."""
    result = result if isinstance(result, dict) else {}
    indicator_text = str(result.get("indicator", "") or "")
    filename_text = str(result.get("file_name", "") or "")
    # File names often separate terms with hyphens, underscores or dots.
    # Preserve the raw string too, so .onion links remain recognisable.
    parts = [
        indicator_text,
        re.sub(r"[-_]+", " ", indicator_text),
        filename_text,
        re.sub(r"[-_]+", " ", filename_text),
        result.get("type", ""),
    ]
    findings = result.get("findings") or []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        parts.append(finding.get("Source", ""))
        parts.append(finding.get("Details", ""))
        metadata = finding.get("metadata")
        if isinstance(metadata, dict):
            for key in ("malware_family", "file_type", "tags", "threat_type", "description"):
                parts.append(metadata.get(key, ""))
    return assess_dark_web_indicators(" ".join(str(part or "") for part in parts), findings)
