"""Official-source scam news and carefully labelled fraud statistics for GTR.

The news feed is read-only. It fetches public RSS/Atom feeds from a fixed
allowlist of official organisations, filters for fraud/scam relevance, and
never accepts arbitrary feed URLs from users.
"""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

import re
import requests


FEEDS = (
    {
        "name": "INTERPOL",
        "region": "Global",
        "url": "https://www.interpol.int/en/News-and-Events/News?format=RSS",
        "domains": ("interpol.int",),
    },
    {
        "name": "Press Information Bureau — India",
        "region": "India",
        "url": "https://pib.gov.in/RssMain.aspx?ModId=6&Lang=1&Regid=3",
        "domains": ("pib.gov.in",),
    },
    {
        "name": "FBI — United States",
        "region": "United States",
        "url": "https://www.fbi.gov/feeds/national-press-releases/rss.xml",
        "domains": ("fbi.gov",),
    },
    {
        "name": "Federal Trade Commission — United States",
        "region": "United States",
        "url": "https://www.ftc.gov/feeds/press-release-consumer-protection.xml",
        "domains": ("ftc.gov",),
    },
)

SCAM_KEYWORDS = (
    "fraud", "scam", "scams", "phishing", "smishing", "vishing",
    "cybercrime", "cyber crime", "online fraud", "financial crime",
    "financial fraud", "investment scam", "romance scam", "sextortion",
    "impersonation", "identity theft", "account takeover", "money mule",
    "scam centre", "scam center", "fake job", "fake loan", "digital arrest",
    "cryptocurrency fraud", "crypto scam", "business email compromise",
    "payment fraud", "malicious link", "social engineering",
)

TOPIC_RULES = (
    ("Investment & crypto", ("investment", "crypto", "cryptocurrency", "trading", "ponzi")),
    ("Impersonation", ("impersonat", "government", "police", "bank staff", "fake bank")),
    ("Phishing & account theft", ("phishing", "smishing", "vishing", "account takeover", "identity theft")),
    ("Job & task scams", ("job scam", "fake job", "task scam", "employment fraud")),
    ("Romance & extortion", ("romance", "sextortion", "blackmail", "extortion")),
    ("Payment & banking fraud", ("payment fraud", "bank fraud", "financial fraud", "money mule", "invoice fraud")),
    ("Cybercrime operation", ("cybercrime", "cyber crime", "scam centre", "scam center", "fraud network")),
)

FRAUD_STATISTICS = (
    {
        "region": "GLOBAL",
        "value": "US$442bn",
        "label": "Estimated financial-fraud losses",
        "period": "2025 estimate",
        "detail": "INTERPOL's 2026 Global Financial Fraud Threat Assessment cites an estimated US$442 billion in global financial-fraud losses for 2025.",
        "source": "INTERPOL — Global Financial Fraud Threat Assessment 2026",
        "url": "https://www.interpol.int/en/Crimes/Financial-crime/Financial-fraud",
        "method": "Global estimate, not a count of reported incidents.",
        "priority": 1,
    },
    {
        "region": "INDIA",
        "value": "82.82 lakh",
        "label": "CFCFRMS complaints received",
        "period": "Through 30 November 2026",
        "detail": "India's Ministry of Home Affairs reported 82.82 lakh complaints received by the Citizen Financial Cyber Fraud Reporting and Management System. Banks and financial institutions had lien-marked ₹13,485 crore.",
        "source": "Press Information Bureau / Ministry of Home Affairs, 22 December 2026",
        "url": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2352987&lang=1&reg=3",
        "method": "Cumulative complaints received by this Indian reporting system; not a verified count of unique victims or adjudicated cases.",
        "priority": 2,
    },
    {
        "region": "UNITED STATES",
        "value": "1,008,597",
        "label": "FBI IC3 complaints",
        "period": "Calendar year 2025",
        "detail": "The FBI's Internet Crime Complaint Center recorded 1,008,597 complaints and US$20.877 billion in reported losses in 2025.",
        "source": "FBI — 2025 Internet Crime Report",
        "url": "https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf",
        "method": "Complaints submitted to the FBI IC3; US-only reporting, not a global total.",
        "priority": 3,
    },
    {
        "region": "UNITED STATES",
        "value": "3 million",
        "label": "FTC fraud reports",
        "period": "Calendar year 2025",
        "detail": "The US Federal Trade Commission reported about 3 million consumer fraud reports and approximately US$15.9 billion in reported losses in 2025.",
        "source": "Federal Trade Commission — 2025 Consumer Sentinel data",
        "url": "https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025",
        "method": "Reports collected by the FTC and data contributors; a separate reporting system from FBI IC3.",
        "priority": 4,
    },
)

USER_AGENT = "GlobalThreatRadar/1.0 (+https://global-threat-radar-cui8.onrender.com)"
MAX_FEED_BYTES = 1_500_000
REQUEST_TIMEOUT = (3.05, 8)


def _local_name(tag):
    return str(tag or "").split("}")[-1].split(":")[-1].lower()


def _child_text(element, names):
    wanted = set(names)
    for child in list(element):
        if _local_name(child.tag) in wanted:
            value = "".join(child.itertext()).strip()
            if value:
                return value
            href = child.attrib.get("href")
            if href:
                return href.strip()
    return ""


def _clean_text(value, max_length=700):
    value = unescape(str(value or ""))
    value = re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1>", " ", value)
    value = re.sub(r"(?s)<[^>]+>", " ", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value[:max_length]


def _parse_date(value):
    value = str(value or "").strip()
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        pass
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _is_allowed_url(url, allowed_domains):
    try:
        parsed = urlsplit(str(url or "").strip())
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return False
        host = parsed.hostname.lower().rstrip(".")
        return any(host == domain or host.endswith("." + domain) for domain in allowed_domains)
    except ValueError:
        return False


def _topic_for(text):
    lowered = str(text or "").lower()
    for topic, keywords in TOPIC_RULES:
        if any(keyword in lowered for keyword in keywords):
            return topic
    return "Scam & fraud update"


def parse_feed(xml_content, feed):
    """Parse RSS 2.0, RSS 1.0 and Atom without trusting external links."""
    allowed_domains = tuple(feed.get("domains") or ())
    if not allowed_domains:
        return []

    root = ElementTree.fromstring(xml_content)
    entries = [
        element for element in root.iter()
        if _local_name(element.tag) in ("item", "entry")
    ]
    parsed_items = []
    for entry in entries:
        title = _clean_text(_child_text(entry, ("title",)), 240)
        summary = _clean_text(_child_text(entry, ("description", "summary", "content", "encoded")), 900)
        link_value = _child_text(entry, ("link", "guid"))
        if not link_value:
            for child in list(entry):
                if _local_name(child.tag) == "link" and child.attrib.get("href"):
                    link_value = child.attrib["href"]
                    break
        link = urljoin(feed["url"], unescape(link_value.strip()))
        if not title or not _is_allowed_url(link, allowed_domains):
            continue

        combined = (title + " " + summary).lower()
        if not any(keyword in combined for keyword in SCAM_KEYWORDS):
            continue

        published = _child_text(entry, ("pubdate", "published", "updated", "date", "issued"))
        parsed_date = _parse_date(published)
        parsed_items.append({
            "title": title,
            "summary": summary or "Open the official source for the full update.",
            "url": link,
            "source": feed["name"],
            "region": feed["region"],
            "published_at": parsed_date.isoformat() if parsed_date else "",
            "sort_date": parsed_date.timestamp() if parsed_date else 0,
            "date_label": parsed_date.strftime("%d %b %Y") if parsed_date else "Date not supplied",
            "topic": _topic_for(combined),
            "is_official_source": True,
        })
    return parsed_items


def fetch_scam_news():
    """Fetch recent scam/fraud headlines from the allowlisted public feeds."""
    articles = []
    source_status = []
    for feed in FEEDS:
        status = {
            "name": feed["name"],
            "region": feed["region"],
            "url": feed["url"],
            "status": "Unavailable",
            "count": 0,
        }
        try:
            response = requests.get(
                feed["url"],
                headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"},
                timeout=REQUEST_TIMEOUT,
            )
            response.raise_for_status()
            content = response.content
            if not content or len(content) > MAX_FEED_BYTES:
                raise ValueError("Feed was empty or larger than the safety limit.")
            items = parse_feed(content, feed)
            for item in items[:20]:
                articles.append(item)
            status["count"] = len(items)
            status["status"] = "Available" if items else "No matching scam headlines"
        except (requests.RequestException, ElementTree.ParseError, ValueError, TypeError):
            status["status"] = "Temporarily unavailable"
        source_status.append(status)

    unique = {}
    for item in articles:
        key = item["url"].split("#", 1)[0]
        if key not in unique:
            unique[key] = item
    ordered = sorted(unique.values(), key=lambda item: item["sort_date"], reverse=True)
    for item in ordered:
        item.pop("sort_date", None)

    return {
        "articles": ordered[:40],
        "sources": source_status,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "all_sources_unavailable": all(item["status"] == "Temporarily unavailable" for item in source_status),
    }


def fraud_statistics():
    """Return immutable, source-attributed snapshots; never sum incompatible totals."""
    return [dict(item) for item in sorted(FRAUD_STATISTICS, key=lambda x: x["priority"])]
