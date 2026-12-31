"""Official-source scam news and carefully labelled fraud statistics for GTR.

The news feed is read-only. It fetches public RSS/Atom feeds from a fixed
allowlist of official organisations, filters for fraud/scam relevance, and
never accepts arbitrary feed URLs from users.
"""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

import re
import requests


FEEDS = (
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
    {
        "name": "National Crime Agency — United Kingdom",
        "region": "United Kingdom",
        "url": "https://www.nationalcrimeagency.gov.uk/news?format=feed&type=rss",
        "domains": ("nationalcrimeagency.gov.uk",),
    },
    {
        "name": "Royal Canadian Mounted Police — Canada",
        "region": "Canada",
        "url": "https://rcmp.ca/en/feed-flux/news-nouvelles",
        "domains": ("rcmp.ca",),
    },
)

# INTERPOL does not expose a public RSS feed at its newsroom URL; these
# selected high-value official alerts are therefore curated with exact source dates.
FEATURED_OFFICIAL_ALERTS = (
    {
        "title": "INTERPOL warns about AI deepfake voice and video scams",
        "summary": "INTERPOL warns that AI tools can imitate friends, colleagues and loved ones in emergency, investment, romance and impersonation scams. Its public advice is to pause and independently validate the request.",
        "url": "https://www.interpol.int/News-and-Events/News/2026/INTERPOL-launches-public-awareness-campaign-highlighting-risk-of-AI-deepfake-scams",
        "source": "INTERPOL — featured official alert",
        "region": "Global",
        "published_at": "2026-10-19T00:00:00+00:00",
        "date_label": "19 Oct 2026",
        "topic": "AI & deepfakes",
        "sort_date": 1792368000,
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "INTERPOL reports a global anti-fraud operation across 97 countries",
        "summary": "Operation First Light 2026 involved 97 countries and territories, with 5,811 arrests and USD 293 million in illicit assets intercepted. The operation targeted social-engineering scams and associated money laundering.",
        "url": "https://www.interpol.int/News-and-Events/News/2026/Over-5-800-arrests-USD-293-million-intercepted-in-global-fraud-bust",
        "source": "INTERPOL — featured official alert",
        "region": "Global",
        "published_at": "2026-07-09T00:00:00+00:00",
        "date_label": "09 Jul 2026",
        "topic": "Global fraud operation",
        "sort_date": 1783555200,
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "FBI warns of scammers impersonating IC3 using AI-generated videos",
        "summary": "The FBI warns that fraudsters are impersonating the Internet Crime Complaint Center, using AI-generated videos and spoofed websites to target victims and collect personal information.",
        "url": "https://www.ic3.gov/PSA/2026/PSA260720",
        "source": "FBI IC3 — featured official alert",
        "region": "United States / Global relevance",
        "published_at": "2026-07-20T00:00:00+00:00",
        "date_label": "20 Jul 2026",
        "topic": "AI impersonation",
        "sort_date": 1784505600,
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "FTC warns about AI-assisted grandparent emergency scams",
        "summary": "The FTC warns that scammers may use digital tools to create fake videos or clone a loved one's voice, then demand urgent money while telling the victim to keep the request secret.",
        "url": "https://consumer.ftc.gov/consumer-alerts/2026/11/grandpa-i-need-your-help-how-spot-and-avoid-grandkid-scams",
        "source": "FTC — featured official alert",
        "region": "United States / Global relevance",
        "published_at": "2026-11-01T00:00:00+00:00",
        "date_label": "Nov 2026",
        "topic": "AI voice & video",
        "sort_date": 1793491200,
        "is_official_source": True,
        "is_featured": True,
    },
)


FEATURED_OFFICIAL_ALERTS = FEATURED_OFFICIAL_ALERTS + (
    {
        "title": "MeitY warns about deepfakes used for impersonation and fraud",
        "summary": "India's Ministry of Electronics and Information Technology says synthetic images, videos and audio can impersonate people, enable fraud and spread disinformation. Public advice: do not trust a realistic face, voice or video as proof. Verify the person through a separate, previously known contact method.",
        "url": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2357233&lang=1&reg=3",
        "source": "Press Information Bureau — Ministry of Electronics & IT",
        "region": "India",
        "published_at": "2026-12-30T18:10:00+00:00",
        "date_label": "30 Dec 2026",
        "topic": "AI deepfake / impersonation",
        "sort_date": int(datetime(2026, 12, 30, 18, 10, tzinfo=timezone.utc).timestamp()),
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "India warns platforms about digital-arrest scams targeting older people",
        "summary": "The Ministry of Electronics and IT describes scammers impersonating police and government officials, using intimidating calls and video calls to demand money or sensitive financial information. No agency arrests a person on a video call. End the call, tell a trusted person and verify through the agency's official contact details.",
        "url": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2356329&lang=1&reg=3",
        "source": "Press Information Bureau — Ministry of Electronics & IT",
        "region": "India",
        "published_at": "2026-12-29T12:04:00+00:00",
        "date_label": "29 Dec 2026",
        "topic": "Digital-arrest impersonation",
        "sort_date": int(datetime(2026, 12, 29, 12, 4, tzinfo=timezone.utc).timestamp()),
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "India: No agency arrests anyone on a video call",
        "summary": "A Government of India warning highlights digital arrest, deepfake and cyber-fraud schemes. Fraudsters may pose as police, investigators or judges, display fabricated documents and demand money. Disconnect, do not pay, preserve call details and report suspected financial fraud immediately at 1930.",
        "url": "https://www.pib.gov.in/PressReleseDetailm.aspx?PRID=2355644&lang=1&reg=1",
        "source": "Press Information Bureau — Ministry of Electronics & IT",
        "region": "India",
        "published_at": "2026-12-27T13:11:00+00:00",
        "date_label": "27 Dec 2026",
        "topic": "Digital arrest / deepfake",
        "sort_date": int(datetime(2026, 12, 27, 13, 11, tzinfo=timezone.utc).timestamp()),
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "INTERPOL: 5,760 suspects identified in a global financial-crime operation",
        "summary": "INTERPOL reports that Operation HAECHI VII involved 48 jurisdictions and identified 5,760 suspects, with approximately US$142 million in assets seized. The operation covered voice phishing, romance scams, online sextortion, investment fraud, business email compromise and e-commerce fraud. These are operation results, not a global count of all scammers.",
        "url": "https://www.interpol.int/en/News-and-Events/News/2026/International-effort-to-tackle-financial-crime-seizes-USD-142-million-in-assets",
        "source": "INTERPOL",
        "region": "Global",
        "published_at": "2026-12-21T00:00:00+00:00",
        "date_label": "21 Dec 2026",
        "topic": "Global fraud operation",
        "sort_date": int(datetime(2026, 12, 21, tzinfo=timezone.utc).timestamp()),
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "CERT-In: Critical warning on AI-driven attacks against business payment workflows",
        "summary": "CERT-In Advisory CIAD-2026-0062 (20 November 2026) describes attackers changing business records or approval relationships, then abusing otherwise legitimate payment workflows. It also reports AI-driven agentic offensive frameworks used for automated reconnaissance, credential attacks and unauthorised access. Organisations should independently verify beneficiary and payment-record changes, restrict privileges and review unusual payment approvals.",
        "url": "https://cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2026-0062&pageid=PUBVLNOTES02",
        "source": "CERT-In Advisory CIAD-2026-0062 — Critical",
        "region": "India / enterprise and public-service systems",
        "published_at": "2026-11-20T00:00:00+00:00",
        "date_label": "20 Nov 2026",
        "topic": "AI agents / payment-workflow abuse",
        "sort_date": int(datetime(2026, 11, 20, tzinfo=timezone.utc).timestamp()),
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "CERT-In: AI-assisted financial threat actor CRAFTY FALCON targets BFSI payment APIs",
        "summary": "CERT-In's 4 November advisory describes an AI-assisted threat actor targeting banks, NBFCs, fintechs and payment providers. The campaign abuses legitimate payment and disbursement APIs for unauthorised transfers. This is an organisational threat: payment providers should monitor privileged API access, independently verify high-risk transfers and report suspicious activity to CERT-In/CSIRT-Fin.",
        "url": "https://www.cert-in.org.in/s2cMainServlet?CACODE=CICA-2026-3651&pageid=PUBADV01",
        "source": "CERT-In / CSIRT-Fin",
        "region": "India",
        "published_at": "2026-11-04T00:00:00+00:00",
        "date_label": "04 Nov 2026",
        "topic": "AI-driven banking attack",
        "sort_date": int(datetime(2026, 11, 4, tzinfo=timezone.utc).timestamp()),
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "Google warns of business-sender spoofing, malicious QR codes and fake support numbers",
        "summary": "Google's 10 December advisory describes fake business profiles and urgent texts about bank credits or unpaid tolls carrying malicious QR codes; highly personalised AI-written messages and real-time face/voice swaps; fake customer-support numbers hidden in compromised pages or PDFs; and contactless-payment relay fraud. Never rely on a number in a message or search-result forum: open the organisation's official app or type its known website yourself. Never scan a QR code to receive money.",
        "url": "https://blog.google/innovation-and-ai/technology/safety-security/fraud-scams-advisory-december-2026/",
        "source": "Google Trust & Safety",
        "region": "Global",
        "published_at": "2026-12-10T00:00:00+00:00",
        "date_label": "10 Dec 2026",
        "topic": "QR / sender spoofing / AI impersonation",
        "sort_date": int(datetime(2026, 12, 10, tzinfo=timezone.utc).timestamp()),
        "is_official_source": True,
        "is_featured": True,
    },
    {
        "title": "CERT-In: Active exploitation warning for Microsoft IIS and ASP.NET vulnerabilities",
        "summary": "CERT-In reports active exploitation of vulnerabilities affecting internet-facing IIS and ASP.NET systems, including CVE-2026-142748, CVE-2026-105519 and related HTTP.sys probing. This is a technical risk for website and server operators. Administrators should identify affected versions, apply the applicable December 2026 Microsoft security updates, and investigate web-shells and abnormal server activity.",
        "url": "https://www.cert-in.org.in/s2cMainServlet?CACODE=CICA-2026-3654&pageid=PUBADV01",
        "source": "CERT-In Current Activities",
        "region": "Global / organisations using affected Microsoft systems",
        "published_at": "2026-12-15T00:00:00+00:00",
        "date_label": "15 Dec 2026",
        "topic": "Active software exploitation",
        "sort_date": int(datetime(2026, 12, 15, tzinfo=timezone.utc).timestamp()),
        "is_official_source": True,
        "is_featured": True,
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
    "deepfake", "voice clone", "voice cloning", "artificial intelligence",
    "ai-generated", "synthetic media",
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
        "url": "https://www.interpol.int/News-and-Events/News/2026/INTERPOL-report-warns-of-increasingly-sophisticated-global-financial-fraud-threat",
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
        "url": "https://www.ftc.gov/news-events/news/press-releases/2026/03/ftc-testifies-joint-economic-committee-agencys-efforts-combat-fraud",
        "method": "Reports collected by the FTC and data contributors; a separate reporting system from FBI IC3.",
        "priority": 4,
    },
    {
        "region": "SINGAPORE",
        "value": "S$913.1m",
        "label": "Reported scam losses",
        "period": "Calendar year 2025",
        "detail": "Singapore recorded 37,308 scam cases and about S$913.1 million in losses in 2025. Both measures declined from 2024, but impersonation scams remained an important concern.",
        "source": "GovTech Singapore — Scam prevention / 2025 figures",
        "url": "https://www.tech.gov.sg/products-and-services/for-citizens/scam-prevention/",
        "method": "Singapore-specific police-reported scam cases and losses; not directly comparable with FBI complaint totals or India's cumulative reporting-system complaints.",
        "priority": 5,
    },
)

# FBI IC3's 2025 table lists countries of complainants, not countries of offenders.
IC3_FOREIGN_COMPLAINANTS_2025 = (
    {"country": "Canada", "complaints": 7479},
    {"country": "India", "complaints": 5879},
    {"country": "Japan", "complaints": 5764},
    {"country": "United Kingdom", "complaints": 4106},
    {"country": "Germany", "complaints": 3056},
    {"country": "Philippines", "complaints": 2725},
    {"country": "Brazil", "complaints": 2686},
    {"country": "France", "complaints": 2326},
    {"country": "Colombia", "complaints": 2222},
    {"country": "Australia", "complaints": 2069},
    {"country": "Mexico", "complaints": 1654},
    {"country": "South Africa", "complaints": 1532},
    {"country": "Pakistan", "complaints": 1514},
    {"country": "Nigeria", "complaints": 1219},
    {"country": "Greece", "complaints": 1205},
    {"country": "Iran", "complaints": 1101},
    {"country": "China", "complaints": 1030},
    {"country": "Spain", "complaints": 993},
    {"country": "Turkey", "complaints": 944},
    {"country": "Italy", "complaints": 918},
)

# Reported transaction destinations in FBI IC3 complaints. These are not
# attribution of offender nationality or proof that fraudsters are based there.
IC3_INTERNATIONAL_WIRE_DESTINATIONS_2025 = (
    {"country_or_territory": "Hong Kong", "reported_transactions": 1858},
    {"country_or_territory": "Mexico", "reported_transactions": 1782},
    {"country_or_territory": "Indonesia", "reported_transactions": 1685},
    {"country_or_territory": "Vietnam", "reported_transactions": 1583},
    {"country_or_territory": "Philippines", "reported_transactions": 1538},
    {"country_or_territory": "China", "reported_transactions": 1301},
    {"country_or_territory": "India", "reported_transactions": 918},
    {"country_or_territory": "Costa Rica", "reported_transactions": 831},
    {"country_or_territory": "United Kingdom", "reported_transactions": 767},
    {"country_or_territory": "United Arab Emirates", "reported_transactions": 550},
)

# Latest published Sumsub Global Fraud Index (2025 edition; 112 countries).
# It assesses country-level fraud resilience, not offender nationality.
FRAUD_RESILIENCE_INDEX_2025 = {
    "year": 2025,
    "coverage": 112,
    "source": "Sumsub — Global Fraud Index 2025",
    "url": "https://sumsub.com/global-fraud-index-2025/",
    "method": (
        "A weighted country-level index using Fraud Activity (50%), Resource Accessibility (20%), "
        "Government Intervention (20%) and Economic Health (10%). It is a fraud-resilience comparison, "
        "not a count of scammers, victims or incidents."
    ),
    "most_protected": (
        "Luxembourg", "Denmark", "Finland", "Norway", "Netherlands",
        "Switzerland", "New Zealand", "Sweden", "Austria", "Singapore",
        "Slovenia", "Israel", "Malta", "Lithuania", "Australia",
    ),
    "least_safeguarded_group": (
        "Tanzania", "India", "Nigeria", "Indonesia", "Pakistan",
    ),
}

# UNODC/INTERPOL reporting identifies criminal scam-centre activity in these
# places. They are operational-hub references, not a league table of citizens.
SCAM_CENTRE_HUBS = (
    {
        "location": "Cambodia",
        "assessment": "Documented scam-centre operations",
        "detail": "UNODC has documented large-scale scam-centre activity, including casino- and special-economic-zone-linked operations.",
        "source": "UNODC — The Nexus Between Cybercrime and Corruption (2025)",
        "url": "https://track.unodc.org/uploads/documents/AC-hubs-and-platforms/south-east-asia/2025.10.21_The_Nexus_Between_Cybercrime_and_Corruption.pdf",
    },
    {
        "location": "Myanmar",
        "assessment": "Documented scam-centre operations",
        "detail": "UNODC and INTERPOL describe scam compounds, including border and special-zone locations; some people working there are trafficked and forced to scam.",
        "source": "UNODC / INTERPOL — 2025–2026 reporting",
        "url": "https://www.interpol.int/News-and-Events/News/2025/INTERPOL-releases-new-information-on-globalization-of-scam-centres",
    },
    {
        "location": "Lao PDR",
        "assessment": "Documented scam-centre operations",
        "detail": "UNODC documents scam-centre activity, including the Golden Triangle Special Economic Zone and other locations.",
        "source": "UNODC — The Nexus Between Cybercrime and Corruption (2025)",
        "url": "https://track.unodc.org/uploads/documents/AC-hubs-and-platforms/south-east-asia/2025.10.21_The_Nexus_Between_Cybercrime_and_Corruption.pdf",
    },
    {
        "location": "Philippines",
        "assessment": "Documented scam-centre operations and law-enforcement raids",
        "detail": "INTERPOL has reported industrial-scale scam-centre operations and law-enforcement action in the Philippines.",
        "source": "INTERPOL — Globalization of scam centres (2025)",
        "url": "https://www.interpol.int/News-and-Events/News/2025/INTERPOL-releases-new-information-on-globalization-of-scam-centres",
    },
    {
        "location": "Other regions",
        "assessment": "Emerging / identified operations",
        "detail": "INTERPOL reports scam-centre activity or emerging hubs in parts of the Middle East, West Africa, Central America and Europe, including Jordan. This is a global and changing threat.",
        "source": "INTERPOL — Global Financial Fraud Threat Assessment (2026)",
        "url": "https://www.interpol.int/News-and-Events/News/2026/INTERPOL-report-warns-of-increasingly-sophisticated-global-financial-fraud-threat",
    },
)

AI_SCAM_ALERTS = (
    {
        "title": "AI voice-clone emergency calls",
        "example": "A familiar voice says a relative has been arrested, injured or needs emergency money.",
        "warning": "A short public audio clip may be enough to imitate someone's voice. A familiar voice is not proof of identity.",
        "action": "Hang up and call the person back using a saved number. Check with another family member and use a private family code phrase.",
        "source": "INTERPOL — AI deepfake awareness campaign (19 October 2026)",
        "url": "https://www.interpol.int/News-and-Events/News/2026/INTERPOL-launches-public-awareness-campaign-highlighting-risk-of-AI-deepfake-scams",
    },
    {
        "title": "Deepfake video calls and executive impersonation",
        "example": "A video call appears to show a manager, bank employee, police officer or family member asking for a transfer or confidential details.",
        "warning": "Faces, voices and live-looking video can be manipulated. Do not treat a video call as authentication.",
        "action": "Stop the call. Verify through a separate, known phone number and an established approval process before sending money or data.",
        "source": "INTERPOL — Global Financial Fraud Threat Assessment (2026)",
        "url": "https://www.interpol.int/News-and-Events/News/2026/INTERPOL-report-warns-of-increasingly-sophisticated-global-financial-fraud-threat",
    },
    {
        "title": "AI-written phishing and perfect-looking messages",
        "example": "A polished email or SMS uses your name, employer, recent purchase or bank to make a convincing request.",
        "warning": "Correct grammar, logos and personal details can be generated or copied. Poor spelling is no longer a reliable test.",
        "action": "Do not use the message's link or number. Open the official app or website yourself and check the request there.",
        "source": "FBI — AI-enhanced phishing and social-engineering warning",
        "url": "https://www.fbi.gov/contact-us/field-offices/sanfrancisco/news/fbi-warns-of-increasing-threat-of-cyber-criminals-utilizing-artificial-intelligence",
    },
    {
        "title": "Fake celebrity and AI investment endorsements",
        "example": "A realistic video of a famous person, business leader or financial expert promotes a guaranteed-return scheme.",
        "warning": "A public figure's face or voice in an advert does not prove that they approved the investment.",
        "action": "Do not invest from an advert, chat group or video link. Check the company and relevant financial regulator independently; reject guaranteed-profit promises.",
        "source": "INTERPOL — Global Financial Fraud Threat Assessment (2026)",
        "url": "https://www.interpol.int/News-and-Events/News/2026/INTERPOL-report-warns-of-increasingly-sophisticated-global-financial-fraud-threat",
    },
    {
        "title": "AI-generated romance profiles and sextortion",
        "example": "A convincing profile or video relationship quickly turns into a request for money, intimate images or secrecy.",
        "warning": "AI-generated profile photos, voice and video can support fake relationships and blackmail.",
        "action": "Do not send money or intimate content. Preserve messages, block/report the account and seek help from trusted people or authorities.",
        "source": "INTERPOL — AI deepfake awareness campaign (19 October 2026)",
        "url": "https://www.interpol.int/News-and-Events/News/2026/INTERPOL-launches-public-awareness-campaign-highlighting-risk-of-AI-deepfake-scams",
    },
    {
        "title": "AI-generated job and recruitment scams",
        "example": "A polished recruiter profile, interview video or job offer asks for a registration fee, identity documents or a wallet recharge.",
        "warning": "AI can create realistic recruiter messages and fake job material. A professional-looking interview is not proof the employer is genuine.",
        "action": "Find the employer's official careers page independently. Never pay to get a job or unlock wages; verify the recruiter through the company switchboard.",
        "source": "INTERPOL — Globalization of scam centres (30 June 2025)",
        "url": "https://www.interpol.int/News-and-Events/News/2025/INTERPOL-releases-new-information-on-globalization-of-scam-centres",
    },
    {
        "title": "AI-generated fake customer support and verification",
        "example": "A chatbot, voice bot or caller imitates a bank, government service, courier or technical-support agent.",
        "warning": "A fluent voice or fast, personalised response does not establish that the contact is genuine.",
        "action": "End the contact and call the organisation using the number printed on your card or shown in its official app or website.",
        "source": "FBI — AI-enabled phishing and impersonation guidance",
        "url": "https://www.fbi.gov/contact-us/field-offices/sanfrancisco/news/fbi-warns-of-increasing-threat-of-cyber-criminals-utilizing-artificial-intelligence",
    },
)

SAFETY_ALERTS = (
    "Keep OTPs, UPI PINs, card PINs, CVV and banking passwords private. A genuine support person does not need them.",
    "To receive money, you do not need to scan a QR code or enter your UPI PIN. Check the payment in your own app.",
    "For an unexpected call or message, use the organisation's official app or a phone number you already know.",
    "Open bank, courier and government-service websites yourself rather than relying on links in unexpected messages.",
    "Install apps from trusted app stores and check the publisher before granting permissions.",
    "A genuine job or refund should not require an advance payment to unlock money. Take a moment to verify.",
    "When a familiar voice or video asks for urgent money, call the person back using a saved contact.",
)

def country_complaint_statistics():
    """Return FBI IC3 international complainant counts, explicitly not offender locations."""
    return [dict(item) for item in IC3_FOREIGN_COMPLAINANTS_2025]


def wire_destination_statistics():
    """Return FBI IC3 countries/territories listed as destinations in reported fraudulent wire transactions."""
    return [dict(item) for item in IC3_INTERNATIONAL_WIRE_DESTINATIONS_2025]


def fraud_resilience_rankings():
    """Return Sumsub's 2025 country-level fraud-resilience groupings and methodology."""
    return {
        "year": FRAUD_RESILIENCE_INDEX_2025["year"],
        "coverage": FRAUD_RESILIENCE_INDEX_2025["coverage"],
        "source": FRAUD_RESILIENCE_INDEX_2025["source"],
        "url": FRAUD_RESILIENCE_INDEX_2025["url"],
        "method": FRAUD_RESILIENCE_INDEX_2025["method"],
        "most_protected": list(FRAUD_RESILIENCE_INDEX_2025["most_protected"]),
        "least_safeguarded_group": list(FRAUD_RESILIENCE_INDEX_2025["least_safeguarded_group"]),
    }


def scam_centre_hubs():
    """Return named operational locations with source context, not country rankings."""
    return [dict(item) for item in SCAM_CENTRE_HUBS]


def ai_scam_alerts():
    return [dict(item) for item in AI_SCAM_ALERTS]


def safety_alerts():
    return list(SAFETY_ALERTS)


CERT_IN_ADVISORIES_URL = "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02&year=2026"
CERT_IN_CURRENT_URL = "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBWEL03"
SINGAPORE_POLICE_MEDIA_HUB_URL = "https://www.police.gov.sg/Media-Hub"


class _AnchorParser(HTMLParser):
    """Extract anchor text and href from a public official advisory listing."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.items = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            attrs = dict(attrs)
            self._href = attrs.get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            title = _clean_text(" ".join(self._text), 300)
            if title and self._href:
                self.items.append((title, self._href))
            self._href = None
            self._text = []


def parse_certin_advisories(html_content):
    """Extract recent CERT-In advisory links; only official CERT-In hosts survive."""
    parser = _AnchorParser()
    parser.feed(html_content.decode("utf-8", errors="replace")
                if isinstance(html_content, bytes) else str(html_content or ""))
    items = []
    seen = set()
    relevant = (
        "vulnerabilit", "ransomware", "ai-driven", "ai agents", "payment workflow",
        "payment api", "threat actor", "exploitation", "malware", "phishing",
        "critical", "actively exploited",
    )
    for title, href in parser.items:
        url = urljoin(CERT_IN_ADVISORIES_URL, unescape(href.strip()))
        if not _is_allowed_url(url, ("cert-in.org.in",)):
            continue
        if not any(word in title.lower() for word in relevant):
            continue
        if url in seen:
            continue
        seen.add(url)
        items.append({
            "title": title,
            "summary": (
                "New entry in CERT-In's official 2026 advisory listing. "
                "Open the advisory to verify its issue date, severity, affected products and recommended mitigations."
            ),
            "url": url,
            "source": "CERT-In — official advisory listing",
            "region": "India / global technical relevance",
            "published_at": "",
            "sort_date": 0,
            "date_label": "Publication date on source page",
            "topic": "CERT-In security advisory",
            "is_official_source": True,
        })
    return items[:15]


def parse_singapore_police_news(html_content):
    """Extract scam/fraud headlines from the official Singapore Police Force Media Hub."""
    parser = _AnchorParser()
    parser.feed(
        html_content.decode("utf-8", errors="replace")
        if isinstance(html_content, bytes) else str(html_content or "")
    )
    items = []
    seen = set()
    for title_value, href in parser.items:
        title = _clean_text(title_value, 240)
        url = urljoin(SINGAPORE_POLICE_MEDIA_HUB_URL, unescape(str(href or "").strip()))
        if not title or not _is_allowed_url(url, ("police.gov.sg",)):
            continue
        path = urlsplit(url).path
        if "/media-hub/news/" not in path.lower():
            continue
        if not any(keyword in title.lower() for keyword in SCAM_KEYWORDS):
            continue
        if url in seen:
            continue
        seen.add(url)
        match = re.search(r"/news/(\d{4})/(\d{2})/(\d{8})_", path, flags=re.IGNORECASE)
        parsed_date = None
        if match:
            try:
                parsed_date = datetime.strptime(match.group(3), "%Y%m%d").replace(tzinfo=timezone.utc)
            except ValueError:
                parsed_date = None
        items.append({
            "title": title,
            "summary": "Official Singapore Police Force update. Open the source for the full details and public guidance.",
            "url": url,
            "source": "Singapore Police Force",
            "region": "Singapore",
            "published_at": parsed_date.isoformat() if parsed_date else "",
            "sort_date": parsed_date.timestamp() if parsed_date else 0,
            "date_label": parsed_date.strftime("%d %b %Y") if parsed_date else "Date on source page",
            "topic": _topic_for(title),
            "is_official_source": True,
        })
    return items[:20]


def fetch_singapore_police_news():
    """Fetch scam/fraud news from the fixed official Singapore Police Force Media Hub."""
    status = {
        "name": "Singapore Police Force — Media Hub",
        "region": "Singapore",
        "url": SINGAPORE_POLICE_MEDIA_HUB_URL,
        "status": "Unavailable",
        "count": 0,
    }
    try:
        response = requests.get(
            SINGAPORE_POLICE_MEDIA_HUB_URL,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html"},
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        final_url = getattr(response, "url", SINGAPORE_POLICE_MEDIA_HUB_URL)
        if not _is_allowed_url(final_url, ("police.gov.sg",)):
            raise ValueError("Singapore Police Force redirected outside its official domain.")
        content = response.content
        if not content or len(content) > MAX_FEED_BYTES:
            raise ValueError("Singapore Police Force page was empty or larger than the safety limit.")
        items = parse_singapore_police_news(content)
        status["count"] = len(items)
        status["status"] = "Available" if items else "No matching scam headlines"
        return items, status
    except (requests.RequestException, ValueError, TypeError):
        status["status"] = "Temporarily unavailable"
        return [], status


def fetch_certin_advisories():
    """Retrieve CERT-In's official advisory listing without accepting arbitrary URLs."""
    try:
        response = requests.get(
            CERT_IN_ADVISORIES_URL,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html"},
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        final_url = getattr(response, "url", CERT_IN_ADVISORIES_URL)
        if not _is_allowed_url(final_url, ("cert-in.org.in",)):
            raise ValueError("CERT-In redirected outside its official domain.")
        content = response.content
        if not content or len(content) > MAX_FEED_BYTES:
            raise ValueError("CERT-In advisory listing was empty or too large.")
        items = parse_certin_advisories(content)
        return items, {
            "name": "CERT-In — advisories",
            "region": "India",
            "url": CERT_IN_ADVISORIES_URL,
            "status": "Available" if items else "No matching advisory entries",
            "count": len(items),
        }
    except (requests.RequestException, ValueError, TypeError):
        return [], {
            "name": "CERT-In — advisories",
            "region": "India",
            "url": CERT_IN_ADVISORIES_URL,
            "status": "Temporarily unavailable",
            "count": 0,
        }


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

    # Retrieve CERT-In's advisory listing on each cache refresh.
    certin_items, certin_status = fetch_certin_advisories()
    articles.extend(certin_items)
    source_status.append(certin_status)

    # Singapore Police Force publishes current scam-enforcement and public-warning
    # headlines on its official Media Hub rather than a public RSS feed.
    singapore_items, singapore_status = fetch_singapore_police_news()
    articles.extend(singapore_items)
    source_status.append(singapore_status)

    # Include hand-curated official alerts from INTERPOL and other agencies
    # whose newsroom pages do not provide a machine-readable public RSS feed.
    for featured_item in FEATURED_OFFICIAL_ALERTS:
        articles.append(dict(featured_item))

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
