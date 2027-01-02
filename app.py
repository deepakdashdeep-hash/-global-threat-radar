import streamlit as st
import pandas as pd
import ipaddress
from urllib.parse import urlsplit, quote
import json
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv
from threat_engine import investigate, get_secret, classify
from message_checker import analyse_message
from personal_exposure import (
    ExposureProviderError, hibp_configured,
    search_email_exposure, search_email_exposure_public,
)
from dark_web_indicators import assess_dark_web_indicators, assess_dark_web_record
from dark_web_watch import fetch_ransomware_live_victims, match_watch_terms, ransomware_live_configured
from gtr_enhancements import fetch_domain_context, urlscan_configured, submit_unlisted_scan, lookup_cve, is_cve, is_amtso_phishing_test_page, is_google_safe_browsing_test_page
import gtr_enhancements as gtr_enhancements_module
from usage_limiter import (
    rate_limit_configured, report_is_complete, public_beta_limits_ready,
    reserve_tool_free_check, finish_tool_free_check, release_tool_free_check,
)
from threat_alerts import (
    email_alerts_configured, send_threat_alert, should_send_threat_alert,
)
from risk_engine import assess_risk
from ip_intelligence import fetch_ip_profile, fetch_ip_registration_country
from historical_intel import get_historical_ip_references
from relationship_graph import build_ip_relationship_graph, RANSOM_ISAC_URL
from malware_tools import analyse_uploaded_file, lookup_malware_family, malwarebazaar_hash_lookup
from security_utils import html_text, safe_display_filename
from scam_news import (
    fetch_scam_news, fraud_statistics, country_complaint_statistics,
    wire_destination_statistics, fraud_resilience_rankings,
    scam_centre_hubs, ai_scam_alerts, safety_alerts,
)
from auth_utils import (
    google_auth_configured, verified_google_identity,
    access_control_configured, access_role_for_email, approved_email_list,
)
from payment_gateway import (
    PaymentGatewayError, PLANS, EXPOSURE_PACKS, payment_configuration_status,
    create_subscription_link, get_user_subscription_status,
    cancel_user_subscription, get_exposure_access, reserve_exposure_report,
    finish_exposure_report, release_exposure_report,
    create_exposure_payment_link, verify_exposure_payment_link,
    list_pending_exposure_payment_links,
)
from international_payment_requests import (
    InternationalPaymentRequestError, submit_payment_request,
    get_latest_user_request, list_payment_requests,
    update_payment_request_status,
)

load_dotenv()
st.set_page_config(page_title="GTR | Global Threat Radar", page_icon="🛡️", layout="wide")

GTR_LOGO_SVG = ""
INDIA_FLAG_SVG = ""
_asset_dir = Path(__file__).resolve().parent / "assets"
_logo_path = _asset_dir / "gtr-mark.svg"
_flag_path = _asset_dir / "india-flag.svg"
if _logo_path.exists():
    GTR_LOGO_SVG = _logo_path.read_text(encoding="utf-8")
if _flag_path.exists():
    INDIA_FLAG_SVG = _flag_path.read_text(encoding="utf-8")


@st.cache_data(ttl=300, show_spinner=False)
def get_scam_news_snapshot():
    """Cache official scam/fraud headlines for 15 minutes."""
    return fetch_scam_news()


def scam_news_ticker_html(snapshot, max_items=8):
    """Build a safe, accessible, horizontally scrolling official-news strip."""
    articles = (snapshot or {}).get("articles", [])[:max_items]
    if not articles:
        ticker_text = "Official scam-news feeds are temporarily unavailable. Open Scam Watch to retry."
        group = (
            '<span class="gtr-ticker-item"><span class="gtr-ticker-tag">SCAM WATCH</span>'
            + ticker_text + "</span>"
        )
    else:
        parts = []
        for article in articles:
            title = html_text(article.get("title", "Scam and fraud update"))
            url = html_text(article.get("url", ""))
            source = html_text(article.get("source", "Official source"))
            region = html_text(article.get("region", ""))
            date_label = html_text(article.get("date_label", ""))
            topic = html_text(article.get("topic", "SCAM ALERT"))
            parts.append(
                '<span class="gtr-ticker-item"><span class="gtr-ticker-tag">'
                + topic + '</span><a class="gtr-ticker-headline" href="' + url
                + '" target="_blank" rel="noopener noreferrer" title="Read official source">'
                + title + '</a><span class="gtr-ticker-meta">'
                + source + " · " + region + " · " + date_label
                + "</span></span>"
            )
        group = "".join(parts)
    return (
        '<style>'
        '.gtr-ticker-shell{overflow:hidden;width:100%;min-height:76px;border:1px solid #234966;'
        'border-top:4px solid #F08A28;border-radius:14px;'
        'background:linear-gradient(100deg,#071D33 0%,#123B5B 55%,#0B2B46 100%);'
        'box-shadow:0 10px 24px rgba(5,18,32,.22);}'
        '.gtr-ticker-track{display:flex;width:max-content;animation:gtrTickerMove 64s linear infinite;will-change:transform;}'
        '.gtr-ticker-group{display:flex;align-items:center;gap:38px;padding:17px 22px;white-space:nowrap;}'
        '.gtr-ticker-item{display:inline-flex;align-items:center;gap:14px;color:#FFFFFF;font-size:19px;font-weight:700;}'
        '.gtr-ticker-tag{font-size:12px;letter-spacing:1.1px;font-weight:950;text-transform:uppercase;'
        'color:#172B3D;background:#FFC36E;border:1px solid #FFE0AF;border-radius:24px;padding:7px 12px;}'
        '.gtr-ticker-shell .gtr-ticker-item a.gtr-ticker-headline{'
        'color:#FFFFFF!important;font-size:21px!important;font-weight:900!important;'
        'line-height:1.3!important;letter-spacing:.1px;text-decoration:none!important;'
        'text-shadow:0 1px 2px rgba(0,0,0,.28);}'
        '.gtr-ticker-shell .gtr-ticker-item a.gtr-ticker-headline:hover{'
        'color:#FFD18C!important;text-decoration:underline!important;}'
        '.gtr-ticker-meta{color:#D3E3EF!important;font-size:14px!important;font-weight:650!important;}'
        '.gtr-ticker-shell:hover .gtr-ticker-track,.gtr-ticker-shell:focus-within .gtr-ticker-track{animation-play-state:paused;}'
        '@media(max-width:768px){'
        '.gtr-ticker-shell{min-height:66px;}'
        '.gtr-ticker-group{gap:24px;padding:14px 16px;}'
        '.gtr-ticker-item{font-size:16px;gap:10px;}'
        '.gtr-ticker-shell .gtr-ticker-item a.gtr-ticker-headline{font-size:18px!important;}'
        '.gtr-ticker-tag{font-size:10px;padding:6px 9px;}'
        '.gtr-ticker-meta{font-size:12px!important;}'
        '}'
        '@keyframes gtrTickerMove{0%{transform:translateX(0)}100%{transform:translateX(-50%)}}'
        '@media(prefers-reduced-motion:reduce){.gtr-ticker-shell{overflow-x:auto}.gtr-ticker-track{animation:none}}'
        '</style>'
        '<div class="gtr-ticker-shell" aria-label="Scrolling official scam and fraud headlines">'
        '<div class="gtr-ticker-track"><div class="gtr-ticker-group">'
        + group + '</div><div class="gtr-ticker-group" aria-hidden="true">'
        + group + "</div></div></div>"
    )


def show_brand_lockup(size=76, compact=False):
    """Render the GTR mark, Indian flag and accessible brand wordmark."""
    if not GTR_LOGO_SVG:
        return
    logo_col, text_col = st.columns([0.55, 5], gap="small")
    with logo_col:
        st.image(GTR_LOGO_SVG, width=size)
    with text_col:
        name_col, flag_col = st.columns([5, 0.8], gap="small")
        with name_col:
            st.markdown(
                '<div class="brand-wordmark">Global Threat Radar</div>'
                '<div class="brand-tagline">Clarity before you click. '
                '<span class="brand-country">MADE IN INDIA</span></div>',
                unsafe_allow_html=True,
            )
        with flag_col:
            if INDIA_FLAG_SVG:
                st.image(INDIA_FLAG_SVG, width=36 if size >= 72 else 25)




DASHBOARD_ILLUSTRATIONS = {
    "link": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 160" role="img" aria-label="Laptop displaying a website address with a protection shield">
      <defs>
        <linearGradient id="link-screen" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#234F72"/><stop offset="1" stop-color="#102D49"/></linearGradient>
        <linearGradient id="link-glow" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#F4B36D"/><stop offset="1" stop-color="#E88A2E"/></linearGradient>
      </defs>
      <circle cx="265" cy="28" r="54" fill="#F7D9B8" opacity=".55"/>
      <path d="M0 18H75" stroke="#E88A2E" stroke-width="5" stroke-linecap="round"/>
      <path d="M75 18H150" stroke="#FFFFFF" stroke-width="5" stroke-linecap="round"/>
      <path d="M150 18H225" stroke="#27734C" stroke-width="5" stroke-linecap="round"/>
      <rect x="58" y="24" width="178" height="105" rx="10" fill="#193A55"/>
      <rect x="65" y="31" width="164" height="90" rx="6" fill="url(#link-screen)"/>
      <rect x="80" y="48" width="128" height="25" rx="8" fill="#FFFFFF"/>
      <circle cx="93" cy="60.5" r="4" fill="#27734C"/>
      <path d="M104 57h73M104 64h52" stroke="#8A9DA9" stroke-width="3" stroke-linecap="round"/>
      <path d="M75 111h144" stroke="#5A839F" stroke-width="2" opacity=".65"/>
      <path d="M43 132h210l29 12H20z" fill="#91A9B7"/>
      <path d="M20 144h262l-13 6H34z" fill="#536F82"/>
      <path d="M155 134h33l-5 5h-24z" fill="#E7EDF0"/>
      <path d="M252 76l28 11-3 34c-2 18-14 28-27 34-14-7-25-18-27-34l-3-34z" fill="#27734C" stroke="#FFFFFF" stroke-width="4"/>
      <path d="m237 109 10 10 18-23" fill="none" stroke="#FFFFFF" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="35" cy="53" r="12" fill="#FBE6D0"/>
      <path d="M30 53h10M35 48v10" stroke="#B56B28" stroke-width="2.5" stroke-linecap="round"/>
    </svg>
    """,
    "message": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 160" role="img" aria-label="Smartphone with message bubbles and a verification shield">
      <defs><linearGradient id="msg-phone" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#244F72"/><stop offset="1" stop-color="#142E49"/></linearGradient></defs>
      <circle cx="62" cy="48" r="31" fill="#DDEBE2"/>
      <circle cx="264" cy="28" r="37" fill="#F9E5CC"/>
      <rect x="111" y="8" width="96" height="143" rx="18" fill="url(#msg-phone)"/>
      <rect x="117" y="17" width="84" height="126" rx="12" fill="#FBFCFD"/>
      <rect x="143" y="12" width="32" height="4" rx="2" fill="#8FA5B3"/>
      <rect x="126" y="34" width="66" height="26" rx="9" fill="#E6F1EA"/>
      <circle cx="137" cy="47" r="5" fill="#27734C"/>
      <path d="M147 43h36M147 50h27" stroke="#5C7483" stroke-width="3" stroke-linecap="round"/>
      <rect x="133" y="69" width="59" height="21" rx="8" fill="#EAF0F7"/>
      <path d="M143 79h39" stroke="#59758D" stroke-width="3" stroke-linecap="round"/>
      <rect x="126" y="98" width="65" height="27" rx="9" fill="#FFF0DF"/>
      <path d="M137 108h40M137 115h30" stroke="#9A652D" stroke-width="3" stroke-linecap="round"/>
      <path d="M62 28c-13 0-23 9-23 21 0 7 3 13 9 17l-3 12 13-6c2 1 3 1 5 1 13 0 23-10 23-24S75 28 62 28Z" fill="#27734C"/>
      <circle cx="54" cy="49" r="3" fill="#FFFFFF"/><circle cx="62" cy="49" r="3" fill="#FFFFFF"/><circle cx="70" cy="49" r="3" fill="#FFFFFF"/>
      <path d="M252 83l25 9-3 30c-2 15-12 24-22 30-12-6-21-15-23-30l-3-30z" fill="#234F72" stroke="#FFFFFF" stroke-width="4"/>
      <path d="m239 113 9 9 17-20" fill="none" stroke="#FFFFFF" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="276" cy="48" r="12" fill="#E88A2E"/><path d="M271 48h10" stroke="#FFFFFF" stroke-width="3" stroke-linecap="round"/>
    </svg>
    """,
    "file": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 160" role="img" aria-label="Documents and digital files protected by a shield">
      <circle cx="258" cy="39" r="61" fill="#DDEBDD" opacity=".8"/>
      <path d="M67 36h68l20 20v83H67z" fill="#DCE7EF" stroke="#9CB1C0" stroke-width="2"/>
      <path d="M135 36v21h20" fill="none" stroke="#9CB1C0" stroke-width="2"/>
      <path d="M92 72h48M92 83h48M92 94h34" stroke="#8EA2B0" stroke-width="4" stroke-linecap="round"/>
      <path d="M123 18h72l19 20v104h-91z" fill="#FFFFFF" stroke="#B9C9D0" stroke-width="2"/>
      <path d="M195 18v21h19" fill="none" stroke="#B9C9D0" stroke-width="2"/>
      <rect x="140" y="55" width="57" height="24" rx="6" fill="#E88A2E"/>
      <text x="168.5" y="71" font-size="12" font-weight="800" font-family="Arial,sans-serif" fill="#FFFFFF" text-anchor="middle">PDF</text>
      <path d="M141 91h55M141 101h45M141 111h34" stroke="#9BAEB8" stroke-width="4" stroke-linecap="round"/>
      <rect x="42" y="105" width="41" height="33" rx="7" fill="#234F72"/>
      <text x="62.5" y="127" font-size="16" font-weight="800" font-family="Arial,sans-serif" fill="#FFFFFF" text-anchor="middle">W</text>
      <path d="M235 72l30 11-4 34c-2 19-14 29-26 36-13-7-25-17-27-36l-4-34z" fill="#27734C" stroke="#FFFFFF" stroke-width="4"/>
      <path d="m220 108 10 10 19-23" fill="none" stroke="#FFFFFF" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    """,
    "help": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 160" role="img" aria-label="Help and support symbol with a protective shield">
      <circle cx="80" cy="78" r="55" fill="#F9E1D0"/>
      <circle cx="247" cy="32" r="31" fill="#E9EFF5"/>
      <path d="M53 77a42 42 0 0 1 84 0" fill="none" stroke="#234F72" stroke-width="12" stroke-linecap="round"/>
      <rect x="47" y="70" width="18" height="37" rx="8" fill="#E88A2E"/>
      <rect x="125" y="70" width="18" height="37" rx="8" fill="#E88A2E"/>
      <path d="M136 106c-5 20-20 27-39 27" fill="none" stroke="#234F72" stroke-width="5" stroke-linecap="round"/>
      <rect x="87" y="126" width="23" height="9" rx="4.5" fill="#234F72"/>
      <path d="M198 37h75a15 15 0 0 1 15 15v35a15 15 0 0 1-15 15h-34l-20 17v-17h-21a15 15 0 0 1-15-15V52a15 15 0 0 1 15-15Z" fill="#FFFFFF" stroke="#D5E0E8" stroke-width="2"/>
      <path d="M234 58c0-8 6-13 14-13s14 5 14 13c0 6-4 9-9 13-4 3-5 5-5 9" fill="none" stroke="#E88A2E" stroke-width="5" stroke-linecap="round"/>
      <circle cx="248" cy="90" r="3" fill="#E88A2E"/>
      <path d="M184 94l22 8-3 25c-2 14-11 22-19 27-10-5-18-13-20-27l-3-25z" fill="#27734C" stroke="#FFFFFF" stroke-width="4"/>
      <path d="m174 119 7 7 14-16" fill="none" stroke="#FFFFFF" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    """,
    "history": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 160" role="img" aria-label="History dashboard with charts and a magnifying glass">
      <circle cx="70" cy="33" r="27" fill="#DCE8F1"/>
      <rect x="52" y="27" width="193" height="111" rx="12" fill="#234F72"/>
      <rect x="60" y="35" width="177" height="93" rx="7" fill="#FFFFFF"/>
      <rect x="72" y="47" width="58" height="8" rx="4" fill="#D7E0E5"/>
      <path d="M74 68h126M74 78h108" stroke="#CBD6DC" stroke-width="3" stroke-linecap="round"/>
      <rect x="78" y="100" width="13" height="18" rx="3" fill="#E88A2E"/>
      <rect x="99" y="89" width="13" height="29" rx="3" fill="#234F72"/>
      <rect x="120" y="79" width="13" height="39" rx="3" fill="#27734C"/>
      <rect x="141" y="93" width="13" height="25" rx="3" fill="#7B9FB7"/>
      <circle cx="218" cy="88" r="33" fill="#EAF1F5" fill-opacity=".88" stroke="#234F72" stroke-width="8"/>
      <path d="m242 113 35 31" stroke="#234F72" stroke-width="13" stroke-linecap="round"/>
      <path d="m205 88 9 9 17-20" fill="none" stroke="#27734C" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    """,
    "plans": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 160" role="img" aria-label="Membership card and Indian rupee coin">
      <circle cx="250" cy="42" r="48" fill="#F8E5C8"/>
      <rect x="49" y="31" width="180" height="107" rx="15" fill="#234F72"/>
      <rect x="59" y="41" width="160" height="87" rx="10" fill="#FFFFFF"/>
      <path d="M59 61h160v18H59z" fill="#E88A2E"/>
      <rect x="77" y="91" width="65" height="8" rx="4" fill="#B9C8D0"/>
      <rect x="77" y="106" width="42" height="7" rx="3.5" fill="#D8E0E4"/>
      <circle cx="181" cy="101" r="17" fill="#EDF4EE" stroke="#27734C" stroke-width="2"/>
      <path d="M173 101h15M177 96c0-4 8-4 8 0 0 5-8 5-8 10h9" stroke="#27734C" stroke-width="2" fill="none" stroke-linecap="round"/>
      <circle cx="256" cy="105" r="32" fill="#E88A2E" stroke="#FFFFFF" stroke-width="5"/>
      <text x="256" y="116" text-anchor="middle" font-family="Arial,sans-serif" font-size="31" font-weight="700" fill="#FFFFFF">₹</text>
      <path d="m246 25 5 11 12 2-9 8 2 12-10-6-10 6 2-12-9-8 12-2z" fill="#E88A2E"/>
    </svg>
    """,
    "tools": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 160" role="img" aria-label="Toolkit with wrench and settings gear">
      <circle cx="252" cy="34" r="43" fill="#E7EBF0"/>
      <path d="M87 42a21 21 0 0 1 32 25l-16 16-15-15 16-16a21 21 0 0 1-17-10Z" fill="#234F72"/>
      <path d="m109 69 34 35" stroke="#234F72" stroke-width="12" stroke-linecap="round"/>
      <path d="M194 35a20 20 0 0 1 30 25l-14 15-15-15 15-15a20 20 0 0 1-16-10Z" fill="#E88A2E"/>
      <path d="m214 60-32 46" stroke="#E88A2E" stroke-width="11" stroke-linecap="round"/>
      <rect x="62" y="88" width="202" height="55" rx="12" fill="#E88A2E"/>
      <path d="M78 90V77a10 10 0 0 1 10-10h45a10 10 0 0 1 10 10v13" fill="none" stroke="#234F72" stroke-width="10"/>
      <rect x="76" y="101" width="174" height="33" rx="7" fill="#F4A54F"/>
      <rect x="143" y="101" width="42" height="13" rx="4" fill="#FFF2E1"/>
      <circle cx="275" cy="113" r="18" fill="#27734C"/>
      <path d="M275 101v24M263 113h24M267 105l16 16M283 105l-16 16" stroke="#FFFFFF" stroke-width="3" stroke-linecap="round"/>
    </svg>
    """,
    "owner": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 160" role="img" aria-label="Administrative control dashboard with settings">
      <rect x="43" y="21" width="190" height="120" rx="13" fill="#234F72"/>
      <rect x="52" y="30" width="172" height="102" rx="8" fill="#FFFFFF"/>
      <rect x="66" y="44" width="78" height="9" rx="4" fill="#E88A2E"/>
      <path d="M67 68h98M67 83h84M67 98h98" stroke="#D2DDE2" stroke-width="5" stroke-linecap="round"/>
      <circle cx="190" cy="69" r="11" fill="#27734C"/><path d="m184 69 4 4 8-9" fill="none" stroke="#FFFFFF" stroke-width="2.5" stroke-linecap="round"/>
      <circle cx="190" cy="97" r="11" fill="#E88A2E"/><path d="m184 97 4 4 8-9" fill="none" stroke="#FFFFFF" stroke-width="2.5" stroke-linecap="round"/>
      <circle cx="262" cy="82" r="42" fill="#EAF0F5" stroke="#234F72" stroke-width="5"/>
      <circle cx="262" cy="82" r="14" fill="#234F72"/>
      <path d="M262 49v12M262 103v12M229 82h12M283 82h12M239 59l9 9M276 96l9 9M285 59l-9 9M248 96l-9 9" stroke="#234F72" stroke-width="7" stroke-linecap="round"/>
    </svg>
    """,
}




INDIA_BANNER_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1440 128" role="img" aria-label="Indian tricolour ribbon and India Gate illustration">
<path d="M0 15 C240 8 360 75 580 55 S880 5 1100 18 S1300 50 1440 15 L1440 0 L0 0Z" fill="#E88A2E"/>
<path d="M0 32 C260 22 390 90 610 69 S900 22 1110 34 S1305 70 1440 36" fill="none" stroke="#FFFDF8" stroke-width="12"/>
<path d="M0 45 C245 33 400 104 620 84 S920 39 1120 49 S1310 88 1440 55" fill="none" stroke="#27734C" stroke-width="9"/>
<g fill="#C99A6A" opacity=".9">
<path d="M1040 88h210v8h-210z"/>
<path d="M1063 88V62h16V47h22V62h17V88z"/>
<path d="M1077 47V38h8V27h14v11h8v9z"/>
<path d="M1079 70h9v18h-9zM1103 70h9v18h-9z"/>
<path d="M1087 88V58h12v30z"/>
<path d="M1132 88V72h14V61h18v27zM1166 88V70h13V56h17v32z"/>
<path d="M1208 88V74h15V60h18v28z"/>
<path d="M1129 67v-9h7v-8h8v8h7v9zM1171 55v-8h7v-7h8v7h7v8z"/>
</g>
<g transform="translate(1290 8)">
<path d="M0 81h132v9H0zM12 81V38h108v43z" fill="#B98556"/>
<path d="M23 38 66 8l43 30z" fill="#D5A477"/>
<path d="M31 38V24h70v14z" fill="#E7C09A"/>
<path d="M49 81V51a17 17 0 0 1 34 0v30z" fill="#FFF8EE"/>
<path d="M7 45h118M18 32h96M0 90h132" stroke="#A9784C" stroke-width="3" fill="none"/>
</g>
<circle cx="1365" cy="41" r="14" fill="none" stroke="#234F72" stroke-width="3"/>
<g stroke="#234F72" stroke-width="1.6"><path d="M1365 27v28M1351 41h28M1355 31l20 20M1375 31l-20 20"/></g>
</svg>"""

def show_india_masthead(compact=False):
    """A restrained Indian tricolour masthead used on GTR entry pages."""
    mode = "india-masthead compact" if compact else "india-masthead"
    st.markdown(
        f'<div class="{mode}"><div class="india-masthead-copy">'
        '<span class="india-masthead-kicker">INDIA’S EVERYDAY ONLINE-SAFETY COMPANION</span>'
        '<span class="india-masthead-caption">Evidence-led checks · Clear guidance · Practical next steps</span>'
        '</div>' + INDIA_BANNER_SVG + '</div>',
        unsafe_allow_html=True,
    )


def dashboard_illustration(name):
    """Return a trusted, local SVG illustration for one dashboard tile."""
    return DASHBOARD_ILLUSTRATIONS.get(name, "")


@st.cache_data(show_spinner=False)
def dashboard_art_data_uri(name):
    """Return local GTR card artwork as a data URI."""
    import base64
    from pathlib import Path

    allowed = {"link", "message", "file", "help", "history", "plans", "tools"}
    if name not in allowed:
        return ""
    path = Path(__file__).resolve().parent / "assets" / "gtr" / f"gtr_{name}.webp"
    try:
        return "data:image/webp;base64," + base64.b64encode(path.read_bytes()).decode("ascii")
    except OSError:
        return ""

def lookup_message_link_locations(links):
    """Resolve up to two message link hosts and check up to two public IPs per host.

    This performs DNS and RDAP queries only. It does not open URLs or follow redirects.
    For URL shorteners, the result describes the shortener service infrastructure,
    not the hidden destination.
    """
    output = []
    for raw_link in list(links or [])[:2]:
        value = str(raw_link or "").strip()
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = (parsed.hostname or "").strip().lower()
        item = {
            "link": value,
            "host": host or "Host could not be extracted",
            "is_shortener": host in {
                "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly",
                "is.gd", "buff.ly", "rb.gy", "shorturl.at",
            },
            "ips": [],
            "note": "",
        }
        if not host:
            item["note"] = "GTR could not extract a hostname from this link."
            output.append(item)
            continue

        candidates = []
        try:
            address = ipaddress.ip_address(host)
            candidates = [address.compressed]
        except ValueError:
            dns_result = fetch_domain_context(value)
            item["host"] = dns_result.get("domain") or host
            records = dns_result.get("records") or {}
            candidates = list(dict.fromkeys(
                (records.get("A") or []) + (records.get("AAAA") or [])
            ))
            if not candidates:
                item["note"] = "No public A or AAAA address was returned by the DNS lookup."

        for ip_text in candidates[:2]:
            try:
                address = ipaddress.ip_address(str(ip_text).strip())
            except ValueError:
                continue
            if not address.is_global:
                continue
            record = fetch_ip_registration_country(address.compressed)
            if record.get("is_public"):
                item["ips"].append(record)
        if not item["ips"] and not item["note"]:
            item["note"] = "No public IP registration country could be established."
        output.append(item)
    return output


def render_subscription_portal(email, settings, subscription_info=None, locked=False, lookup_error=None):
    """Show GTR monthly plans and a hosted Razorpay subscription checkout link."""
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-billing-hero{
          position:relative;isolation:isolate;display:grid;
          grid-template-columns:minmax(0,1fr) 130px;align-items:center;gap:20px;
          overflow:hidden;margin:0 0 16px;padding:25px 28px;
          border:1px solid #174B70;border-left:6px solid #F29A2E;border-radius:21px;
          background:
            radial-gradient(circle at 91% 18%,rgba(0,190,235,.27),transparent 27%),
            radial-gradient(circle at 6% 100%,rgba(244,145,37,.22),transparent 27%),
            linear-gradient(112deg,#061D39 0%,#0B3158 58%,#073C56 100%);
          box-shadow:0 13px 30px rgba(10,39,65,.18);
        }
        .gtr-billing-kicker{color:#FFD178;font-size:10px;font-weight:950;letter-spacing:2px;margin-bottom:8px;}
        .gtr-billing-title{color:#FFFFFF;font-size:clamp(29px,3vw,43px);font-weight:950;line-height:1.1;letter-spacing:-1px;}
        .gtr-billing-title span{color:#FFC65A;}
        .gtr-billing-subtitle{margin-top:8px;color:#E5F0F8;font-size:14px;line-height:1.5;font-weight:550;}
        .gtr-billing-pills{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px;}
        .gtr-billing-pills span{padding:6px 11px;border:1px solid rgba(227,242,251,.28);
          border-radius:999px;background:rgba(255,255,255,.09);color:#F5FAFD;font-size:10px;font-weight:850;}
        .gtr-billing-hero-mark{display:flex;align-items:center;justify-content:center;font-size:76px;
          filter:drop-shadow(0 8px 15px rgba(0,0,0,.32));}
        .gtr-billing-note{display:flex;align-items:flex-start;gap:12px;margin:0 0 12px;padding:14px 17px;
          border:1px solid #D1E2EE;border-left:5px solid #F2A12D;border-radius:14px;
          background:linear-gradient(100deg,#FFF7E9 0%,#F4F9FC 100%);
          color:#334D60;font-size:13px;line-height:1.5;}
        .gtr-billing-note strong{color:#16476B;}
        .gtr-billing-note-icon{font-size:22px;line-height:1.1;flex:0 0 auto;}
        .gtr-billing-account{margin:0 0 16px;padding:9px 13px;border:1px solid #D7E5EA;
          border-radius:11px;background:#FFFFFF;color:#38576B;font-size:12px;line-height:1.45;}
        .gtr-billing-account strong{color:#173D5A;}
        .gtr-billing-plans{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin:0 0 15px;}
        .gtr-billing-plan{position:relative;isolation:isolate;display:flex;flex-direction:column;
          min-height:218px;overflow:hidden;padding:21px 23px 19px;border-radius:19px;
          box-shadow:0 11px 25px rgba(15,45,70,.14);border:1px solid rgba(255,255,255,.34);}
        .gtr-billing-plan:after{content:"";position:absolute;z-index:-1;right:-32px;bottom:-74px;
          width:210px;height:180px;border:1px solid rgba(255,255,255,.22);border-radius:50%;
          box-shadow:0 0 0 17px rgba(255,255,255,.045),0 0 0 36px rgba(255,255,255,.025);}
        .gtr-billing-plan.personal{background:linear-gradient(125deg,#0B4776 0%,#087BA7 100%);}
        .gtr-billing-plan.business{background:linear-gradient(125deg,#08643D 0%,#15945A 100%);}
        .gtr-billing-plan-top{display:flex;align-items:center;justify-content:space-between;gap:10px;}
        .gtr-billing-plan-name{color:#FFFFFF;font-size:21px;font-weight:950;letter-spacing:-.3px;}
        .gtr-billing-plan-icon{width:45px;height:45px;display:flex;align-items:center;justify-content:center;
          border-radius:14px;background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.32);font-size:24px;}
        .gtr-billing-plan-badge{align-self:flex-start;margin-top:11px;padding:5px 9px;border-radius:999px;
          background:rgba(255,255,255,.14);border:1px solid rgba(255,255,255,.28);
          color:#FFFFFF;font-size:9px;font-weight:950;letter-spacing:1.1px;}
        .gtr-billing-price{margin-top:12px;color:#FFD36D;font-size:clamp(28px,2.5vw,37px);
          font-weight:1000;line-height:1.1;letter-spacing:-.8px;}
        .gtr-billing-price small{font-size:15px;color:#FFFFFF;font-weight:750;letter-spacing:0;}
        .gtr-billing-plan-copy{margin-top:8px;color:#F0F7FB;font-size:13px;font-weight:600;line-height:1.45;}
        .gtr-billing-plan-foot{margin-top:auto;padding-top:15px;color:rgba(255,255,255,.88);
          font-size:11px;font-weight:700;line-height:1.4;}
        .gtr-billing-terms{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:11px;margin:5px 0 16px;}
        .gtr-billing-term{padding:13px 15px;border:1px solid #D9E4E9;border-radius:13px;
          background:linear-gradient(135deg,#FFFFFF,#F3F7FA);color:#425A6B;font-size:12px;line-height:1.5;}
        .gtr-billing-term strong{display:block;margin-bottom:4px;color:#174B70;font-size:12px;}
        @media(max-width:760px){
          .gtr-billing-hero{grid-template-columns:1fr;padding:20px;}
          .gtr-billing-hero-mark{display:none;}
          .gtr-billing-plans,.gtr-billing-terms{grid-template-columns:1fr;}
          .gtr-billing-plan{min-height:190px;}
        }
        </style>
        <section class="gtr-billing-hero">
          <div>
            <div class="gtr-billing-kicker">GTR / PLANS & BILLING</div>
            <div class="gtr-billing-title">Choose how you <span>power</span> GTR.</div>
            <div class="gtr-billing-subtitle">Simple plans. Secure monthly billing. Support a safer digital experience for everyone.</div>
            <div class="gtr-billing-pills"><span>🛡️ FREE BETA AVAILABLE</span><span>🔒 SECURE RAZORPAY CHECKOUT</span><span>🇮🇳 MADE IN INDIA</span></div>
          </div>
          <div class="gtr-billing-hero-mark" aria-hidden="true">🛡️💳</div>
        </section>
        <div class="gtr-billing-note"><span class="gtr-billing-note-icon">💡</span><span><strong>GTR remains free to use during the public beta.</strong> Personal and Business subscriptions are optional ways to support GTR's ongoing development. They do not currently add separate investigation allowances or paid-only features.</span></div>
        """),
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="gtr-billing-account"><strong>Signed in with verified Google account:</strong> '
        + html_text(email) + '</div>',
        unsafe_allow_html=True,
    )
    personal_price = html_text(PLANS["personal"]["display_price"])
    st.markdown(
        '<section class="gtr-billing-plans">'
        '<article class="gtr-billing-plan personal">'
        '<div class="gtr-billing-plan-top"><div class="gtr-billing-plan-name">GTR Personal</div>'
        '<div class="gtr-billing-plan-icon">👤</div></div>'
        '<div class="gtr-billing-plan-badge">FOR EVERYDAY PERSONAL USE</div>'
        '<div class="gtr-billing-price">' + personal_price + '</div>'
        '<div class="gtr-billing-plan-copy">About ₹5 per day, billed monthly at ₹150.</div>'
        '<div class="gtr-billing-plan-foot">For one person using GTR for everyday online-safety checks.</div>'
        '</article>'
        '<article class="gtr-billing-plan business">'
        '<div class="gtr-billing-plan-top"><div class="gtr-billing-plan-name">GTR Business</div>'
        '<div class="gtr-billing-plan-icon">🏢</div></div>'
        '<div class="gtr-billing-plan-badge">FOR BUSINESS ACCOUNTS</div>'
        '<div class="gtr-billing-price">₹1,500 <small>/ month</small></div>'
        '<div class="gtr-billing-plan-copy">Business-priced monthly subscription for the signed-in account.</div>'
        '<div class="gtr-billing-plan-foot">A business option for organisations supporting GTR.</div>'
        '</article>'
        '</section>'
        '<section class="gtr-billing-terms">'
        '<div class="gtr-billing-term"><strong>↻ Monthly renewal</strong>Subscriptions renew monthly. The current integration creates a 120-cycle (10-year maximum) subscription; you can request cancellation at the end of the current billing cycle.</div>'
        '<div class="gtr-billing-term"><strong>▦ Usage policy</strong>Investigation allowances continue to follow the current GTR usage policy. Separate Personal and Business usage limits have not yet been implemented. Business multi-seat/team administration is not included in this first release.</div>'
        '</section>',
        unsafe_allow_html=True,
    )

    st.divider()
    with st.container(border=True):
        st.markdown("### Outside India? Request payment instructions")
        st.write(
            "Tell us your country and preferred plan. The GTR team will review your request "
            "and contact your verified Google email with any currently available payment options."
        )
        st.caption(
            "This is an enquiry only. No payment is taken and no subscription or paid access is activated. "
            "Never enter card numbers, CVV, bank details, passwords or OTPs in this form."
        )
        request_service_ready = True
        latest_request = None
        try:
            latest_request = get_latest_user_request(settings, email)
        except InternationalPaymentRequestError:
            request_service_ready = False
            st.warning(
                "International payment requests are being set up. Please check back shortly."
            )

        if request_service_ready and latest_request:
            request_status_labels = {
                "new": "Received — awaiting review",
                "payment_details_sent": "Payment instructions sent — check your email",
                "paid": "Payment marked as received — GTR access is not automatically changed",
                "closed": "Request closed",
            }
            st.info(
                "Your latest request: "
                + request_status_labels.get(latest_request.get("status"), "Status updated")
                + " · "
                + str(latest_request.get("plan_key", "")).title()
                + " plan"
            )

        if request_service_ready and not (
            latest_request and latest_request.get("status") in ("new", "payment_details_sent")
        ):
            with st.form("gtr_international_payment_request_form"):
                st.caption("Your verified GTR email: " + str(email))
                country = st.text_input(
                    "Country / region",
                    placeholder="e.g. United States, United Kingdom, UAE",
                    max_chars=100,
                )
                international_plan = st.selectbox(
                    "Which plan are you interested in?",
                    options=["personal", "business"],
                    format_func=lambda key: "GTR Personal" if key == "personal" else "GTR Business",
                    key="gtr_international_plan",
                )
                request_note = st.text_area(
                    "Optional note",
                    placeholder="Optional: tell us if you need an invoice or have a billing question. Do not enter payment details.",
                    max_chars=400,
                    height=85,
                )
                request_ack = st.checkbox(
                    "I understand this is an enquiry only. No payment will be taken and no access is activated by submitting it.",
                    key="gtr_international_request_ack",
                )
                request_submit = st.form_submit_button(
                    "Request international payment details",
                    type="primary",
                    use_container_width=True,
                    disabled=not request_ack,
                )
            if request_submit:
                try:
                    request_row = submit_payment_request(
                        settings, email, country, international_plan, request_note
                    )
                    if request_row.get("already_pending"):
                        st.info("You already have a pending enquiry for this plan. The GTR team will review it.")
                    else:
                        st.success(
                            "Your request has been received. The GTR team will review it and contact "
                            "your verified Google email. Reference: "
                            + str(request_row.get("id", ""))[:8].upper()
                        )
                except InternationalPaymentRequestError as exc:
                    st.error(str(exc))

    configured, missing = payment_configuration_status(settings)
    if not configured:
        st.warning("Online checkout is not ready yet. The GTR owner must finish the secure payment setup.")
        st.write("Missing setup: " + ", ".join(missing))
        if lookup_error:
            st.caption("Subscription status could not be checked: " + str(lookup_error))
        return

    if subscription_info and subscription_info.get("active"):
        st.success(
            f"Your {subscription_info.get('plan_name', 'GTR')} subscription is active "
            f"({subscription_info.get('display_price', '')})."
        )
        if subscription_info.get("has_scheduled_changes"):
            st.info("A subscription change or cancellation is scheduled. Check your Razorpay subscription details for the effective date.")
        if st.button("Cancel renewal at the end of this billing cycle", key="gtr_cancel_subscription"):
            try:
                result = cancel_user_subscription(
                    settings, email, subscription_info.get("subscription_id", "")
                )
                st.success("Cancellation has been requested for the end of the current billing cycle.")
                st.session_state["gtr_subscription_status_notice"] = result
                st.rerun()
            except PaymentGatewayError as exc:
                st.error(str(exc))
        return

    if lookup_error:
        st.error("GTR cannot safely start or verify a payment until the subscription database is available.")
        st.caption(str(lookup_error))
        st.info("Ask the GTR owner to run database/razorpay_subscriptions.sql in Supabase and verify the Razorpay and Supabase settings in Render.")
        return

    if subscription_info and subscription_info.get("short_url"):
        status = str(subscription_info.get("status") or "created").replace("_", " ").title()
        st.info(f"Most recent subscription status: {status}. Complete the hosted Razorpay authorisation/payment to activate access.")
        st.link_button("Continue to secure Razorpay checkout", subscription_info["short_url"], use_container_width=True)

    plan_key = st.radio(
        "Select a monthly plan",
        options=["personal", "business"],
        format_func=lambda key: f"{PLANS[key]['name']} — {PLANS[key]['display_price']}",
        horizontal=True,
        key="gtr_subscription_plan_choice",
    )
    if st.button("Create secure subscription link", type="primary", use_container_width=True, key="gtr_create_subscription"):
        try:
            link = create_subscription_link(settings, email, plan_key)
            st.session_state["gtr_subscription_checkout"] = {
                "email": email,
                "subscription_id": link["subscription_id"],
                "short_url": link["short_url"],
                "plan_name": link["plan_name"],
                "display_price": link["display_price"],
            }
            st.success("Your Razorpay subscription link is ready.")
        except PaymentGatewayError as exc:
            st.error(str(exc))

    checkout = st.session_state.get("gtr_subscription_checkout") or {}
    if checkout.get("email") == email and checkout.get("short_url"):
        st.info(
            f"{checkout.get('plan_name')} · {checkout.get('display_price')}. "
            "Complete the authorisation on Razorpay, then return here and refresh the status."
        )
        st.link_button("Open secure Razorpay checkout", checkout["short_url"], use_container_width=True)

    left, right = st.columns(2)
    with left:
        if st.button("Refresh subscription status", use_container_width=True, key="gtr_refresh_subscription"):
            try:
                refreshed = get_user_subscription_status(settings, email)
                if refreshed.get("active"):
                    st.success("Payment verified. Your GTR subscription is active.")
                    st.rerun()
                elif refreshed.get("status") == "not_subscribed":
                    st.info("No subscription was found for this Google account yet.")
                else:
                    st.warning(
                        "Razorpay currently reports: "
                        + str(refreshed.get("status", "unknown")).replace("_", " ").title()
                        + ". Paid access is granted only after the subscription becomes active."
                    )
            except PaymentGatewayError as exc:
                st.error(str(exc))
    with right:
        st.caption("Need help with a payment? Contact the GTR operator using the privacy contact shown in GTR.")



# Calm, confidence-building visual language: clear hierarchy, high contrast,
# no fear-based countdowns, fake activity counters or false "safe" guarantees.
st.markdown("""
<style>
:root {
  --gtr-bg:#07111f;
  --gtr-panel:#0d1e33;
  --gtr-panel-2:#102842;
  --gtr-line:#244665;
  --gtr-cyan:#36d8ef;
  --gtr-blue:#6685ff;
  --gtr-violet:#8b75ff;
  --gtr-green:#49dfb7;
  --gtr-amber:#ffc46b;
  --gtr-text:#f2f7ff;
  --gtr-muted:#a8bbd1;
}
.stApp {
  background:
    radial-gradient(ellipse at 82% 0%, rgba(55,115,210,.20) 0, transparent 34%),
    radial-gradient(ellipse at 8% 36%, rgba(31,205,220,.08) 0, transparent 30%),
    linear-gradient(145deg,#07111f 0%,#09182a 48%,#07101d 100%);
  color:var(--gtr-text);
}
.block-container { max-width:1460px; padding-top:2.4rem !important; padding-bottom:3rem; }
/* Keep large headings clear of the Streamlit top toolbar and prevent glyph clipping. */
.hero-title { display:block; overflow:visible; line-height:1.24; padding-top:.12em; }
[data-testid="stSidebar"] {
  background:
    radial-gradient(ellipse at 15% 0%,rgba(48,115,182,.16),transparent 38%),
    linear-gradient(180deg,#0b1b2e 0%,#081525 100%);
  border-right:1px solid #25445f;
}
[data-testid="stSidebar"] * { color:#eaf3ff; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { color:#b5c7da; }
.hero-wrap {
  position:relative; overflow:hidden;
  border:1px solid rgba(75,174,214,.38);
  border-radius:22px; padding:30px 32px;
  background:
    radial-gradient(circle at 92% 15%,rgba(80,119,255,.22),transparent 34%),
    linear-gradient(118deg,rgba(14,43,69,.98),rgba(12,31,54,.98) 58%,rgba(10,55,67,.96));
  box-shadow:0 18px 54px rgba(0,0,0,.25), inset 0 1px 0 rgba(255,255,255,.035);
}
.hero-wrap:after {
  content:""; position:absolute; width:210px; height:210px; right:-95px; bottom:-130px;
  border:1px solid rgba(54,216,239,.23); border-radius:50%;
  box-shadow:0 0 0 22px rgba(54,216,239,.025),0 0 0 48px rgba(102,133,255,.025);
  pointer-events:none;
}
.hero-kicker { color:var(--gtr-cyan); font-size:11px; font-weight:850; letter-spacing:2.5px; text-transform:uppercase; }
.hero-title { color:#f7faff; font-size:clamp(30px,4vw,45px); line-height:1.1; font-weight:850; letter-spacing:-1.45px; margin:9px 0 11px 0; }
.hero-copy { color:#c5d5e7; font-size:15px; line-height:1.7; max-width:820px; }
.trust-strip { margin-top:19px; display:flex; flex-wrap:wrap; gap:9px; }
.trust-chip {
  background:rgba(5,18,32,.48); border:1px solid rgba(89,170,199,.32);
  border-radius:30px; padding:7px 12px; color:#d1f4f4; font-size:11px; font-weight:700;
}
.section-title { color:#f1f7ff; font-size:23px; font-weight:800; margin:16px 0 5px 0; letter-spacing:-.4px; }
.section-copy { color:var(--gtr-muted); font-size:13px; line-height:1.6; }
.gtr-card {
  background:linear-gradient(148deg,rgba(18,46,73,.98),rgba(11,28,47,.98));
  border:1px solid rgba(69,125,166,.42); border-radius:16px;
  padding:18px 19px; min-height:108px;
  box-shadow:0 9px 28px rgba(0,0,0,.14),inset 0 1px 0 rgba(255,255,255,.025);
  transition:transform .18s ease,border-color .18s ease,box-shadow .18s ease;
}
.gtr-card:hover { transform:translateY(-2px); border-color:rgba(54,216,239,.65); box-shadow:0 13px 32px rgba(0,0,0,.22),0 0 22px rgba(54,216,239,.06); }
.gtr-card-label { color:#9eb8d1; font-size:10px; font-weight:850; letter-spacing:1.4px; text-transform:uppercase; }
.gtr-card-value { color:#f5f9ff; font-size:26px; font-weight:850; margin-top:8px; line-height:1.15; }
.gtr-card-foot { color:#aebfd2; font-size:11px; margin-top:7px; line-height:1.45; }
.gtr-panel { background:linear-gradient(145deg,rgba(14,34,56,.96),rgba(10,25,42,.96)); border:1px solid #294965; border-radius:16px; padding:19px 21px; box-shadow:0 10px 26px rgba(0,0,0,.12); }
.gtr-muted { color:var(--gtr-muted); }

/* Report colour language: red is risk awareness; green is safe recommended action. */
.gtr-warning-card {
  border:1px solid rgba(248,113,113,.58);
  border-left:4px solid #ef4444;
  border-radius:12px;
  background:linear-gradient(120deg,rgba(105,27,37,.34),rgba(67,23,34,.23));
  padding:13px 15px;
  margin:9px 0;
  color:#fee2e2;
}
.gtr-warning-card strong { color:#fecaca; display:block; margin-bottom:5px; }
.gtr-safe-card {
  border:1px solid rgba(74,222,128,.45);
  border-left:4px solid #22c55e;
  border-radius:12px;
  background:linear-gradient(120deg,rgba(15,92,57,.30),rgba(12,65,49,.22));
  padding:13px 15px;
  margin:9px 0;
  color:#dcfce7;
}
.gtr-safe-card strong { color:#86efac; display:block; margin-bottom:5px; }
.gtr-origin-note {
  border:1px solid rgba(251,191,36,.45);
  border-left:4px solid #f59e0b;
  border-radius:12px;
  background:rgba(92,64,17,.23);
  padding:12px 15px;
  color:#fef3c7;
}

/* Primary actions: luminous cyan-to-blue, secondary actions: quiet outlined panels. */
div.stButton>button, div.stFormSubmitButton>button, [data-testid="stLinkButton"] a {
  border-radius:11px; min-height:44px; padding:.55rem 1rem;
  font-weight:800; letter-spacing:.1px; transition:all .18s ease;
  text-decoration:none;
}
div.stButton>button[kind="primary"], div.stFormSubmitButton>button[kind="primary"] {
  background:linear-gradient(105deg,#35d9e9 0%,#4ab9f5 52%,#7185ff 100%);
  color:#061727; border:1px solid rgba(176,245,255,.55);
  box-shadow:0 6px 20px rgba(46,185,230,.18),inset 0 1px 0 rgba(255,255,255,.36);
}
div.stButton>button[kind="primary"]:hover, div.stFormSubmitButton>button[kind="primary"]:hover {
  background:linear-gradient(105deg,#7beafa 0%,#83d5ff 52%,#9daaff 100%);
  color:#041421; transform:translateY(-2px);
  box-shadow:0 10px 27px rgba(46,185,230,.28);
}
div.stButton>button:not([kind="primary"]), div.stFormSubmitButton>button:not([kind="primary"]) {
  background:linear-gradient(145deg,#142c46,#10243a);
  color:#dceeff; border:1px solid #365873;
}
div.stButton>button:not([kind="primary"]):hover, div.stFormSubmitButton>button:not([kind="primary"]):hover {
  background:linear-gradient(145deg,#1a3b5d,#163451);
  color:#ffffff; border-color:#55cde2; transform:translateY(-1px);
  box-shadow:0 7px 19px rgba(31,170,206,.12);
}
[data-testid="stLinkButton"] a {
  display:flex; align-items:center; justify-content:center;
  background:linear-gradient(105deg,#35d9e9,#4ab9f5 56%,#7185ff);
  color:#061727!important; border:1px solid rgba(176,245,255,.5);
  box-shadow:0 6px 20px rgba(46,185,230,.17);
}
[data-testid="stLinkButton"] a:hover { filter:brightness(1.12); transform:translateY(-1px); box-shadow:0 9px 24px rgba(46,185,230,.25); }
div.stButton>button:focus-visible, div.stFormSubmitButton>button:focus-visible, [data-testid="stLinkButton"] a:focus-visible {
  outline:3px solid rgba(255,196,107,.9)!important; outline-offset:3px!important;
}
div.stButton>button:disabled { background:#26384b!important; color:#8194a8!important; border-color:#35495d!important; box-shadow:none!important; }

/* Inputs and selection controls */
div[data-testid="stTextInput"] input, div[data-testid="stTextArea"] textarea,
div[data-testid="stNumberInput"] input {
  border-radius:11px; border:1px solid #365a78; background:#0e243b; color:#f5f9ff; min-height:45px;
}
div[data-testid="stTextInput"] input:focus, div[data-testid="stTextArea"] textarea:focus,
div[data-testid="stNumberInput"] input:focus {
  border-color:var(--gtr-cyan); box-shadow:0 0 0 2px rgba(54,216,239,.18);
}
div[data-testid="stSelectbox"] > div, div[data-testid="stMultiSelect"] > div { border-radius:10px; }
div[data-testid="stAlert"] { border-radius:13px; border-width:1px; }
hr { border-color:#294760; }

/* Left navigation: active-page tick sits alongside the item below the MENU heading. */
[data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] { display:flex; flex-direction:column; gap:5px; }
[data-testid="stSidebar"] [data-testid="stRadio"] label {
  position:relative!important; display:flex!important; align-items:center!important;
  min-height:41px; padding:8px 11px 8px 38px!important;
  border:1px solid transparent!important; border-radius:10px!important;
  background:transparent!important; cursor:pointer; transition:all .16s ease;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:hover {
  background:rgba(35,78,111,.35)!important; border-color:rgba(71,147,184,.26)!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {
  background:linear-gradient(100deg,rgba(34,115,145,.26),rgba(62,83,155,.24))!important;
  border-color:rgba(69,204,225,.48)!important;
  box-shadow:inset 3px 0 0 #45d8e9,0 5px 16px rgba(0,0,0,.12);
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:before {
  content:""; position:absolute; left:13px; top:50%; transform:translateY(-50%);
  width:16px; height:16px; border-radius:5px;
  border:1px solid #55738d; background:#102940;
  display:flex; align-items:center; justify-content:center;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked):before {
  content:"✓"; color:#061b28; font-size:12px; font-weight:950;
  border-color:#50e0e9; background:linear-gradient(145deg,#57e5e6,#76bfff);
  box-shadow:0 0 13px rgba(54,216,239,.26);
}
[data-testid="stSidebar"] [data-testid="stRadio"] label > div:first-child {
  width:0!important; min-width:0!important; margin:0!important; padding:0!important;
  opacity:0!important; overflow:hidden!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:focus-visible) {
  outline:2px solid rgba(255,196,107,.85)!important; outline-offset:2px;
}
[data-testid="stSidebar"] [data-testid="stRadio"] > label {
  color:#7ee7ef!important; font-size:10px!important; font-weight:900!important;
  letter-spacing:2px!important; text-transform:uppercase!important;
  padding:0 0 9px 0!important; min-height:0!important; border:0!important;
  background:transparent!important; box-shadow:none!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] > label:before { display:none!important; }

.gtr-status-dot { display:inline-block; height:8px; width:8px; border-radius:50%; background:var(--gtr-green); margin-right:7px; box-shadow:0 0 0 0 rgba(73,223,183,.48); animation:gtrPulse 2.4s infinite; }
@keyframes gtrPulse { 0%{box-shadow:0 0 0 0 rgba(73,223,183,.42)} 70%{box-shadow:0 0 0 8px rgba(73,223,183,0)} 100%{box-shadow:0 0 0 0 rgba(73,223,183,0)} }
div[data-testid="stExpander"] { border:1px solid #2c4b68; border-radius:13px; background:rgba(13,30,48,.62); }
small { color:var(--gtr-muted); }
@media (max-width: 700px) {
  .hero-wrap { padding:23px 20px; border-radius:17px; }
  .hero-title { font-size:31px; }
  .gtr-card { padding:15px; }
}

/* GTR LIGHT TRUST THEME — calm, spacious, clear and readable. */
:root {
  color-scheme: light;
  --gtr-bg:#F4F8F6;
  --gtr-panel:#FFFFFF;
  --gtr-panel-2:#EEF6F2;
  --gtr-line:#D8E7E0;
  --gtr-cyan:#17877E;
  --gtr-blue:#3D8E8A;
  --gtr-violet:#7489A7;
  --gtr-green:#3D8D54;
  --gtr-amber:#A56A12;
  --gtr-text:#183D37;
  --gtr-muted:#5A706A;
}
html, body, [data-testid="stAppViewContainer"] { background:#F4F8F6!important; }
.stApp {
  background:
    radial-gradient(ellipse at 92% 0%, rgba(111,190,167,.12) 0, transparent 35%),
    radial-gradient(ellipse at 5% 48%, rgba(196,225,211,.24) 0, transparent 32%),
    linear-gradient(145deg,#F7FAF8 0%,#F1F7F4 54%,#F7FAF8 100%)!important;
  color:#183D37!important;
}
[data-testid="stHeader"] { background:rgba(247,250,248,.90)!important; }
.block-container { max-width:1460px; padding-top:2.1rem!important; padding-bottom:3rem; }
.stApp h1,.stApp h2,.stApp h3,.stApp h4,.stApp h5 {
  color:#183D37!important;
}
.stApp [data-testid="stMarkdownContainer"] p,
.stApp [data-testid="stCaptionContainer"],
.stApp label,
.stApp li { color:#4D655F; }
.stApp [data-testid="stCaptionContainer"] { color:#647A73!important; }
[data-testid="stSidebar"] {
  background:linear-gradient(180deg,#EDF5F1 0%,#E7F1EC 100%)!important;
  border-right:1px solid #D6E5DE!important;
}
[data-testid="stSidebar"] * { color:#24443E!important; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] { color:#5D756D!important; }
.brand-wordmark {
  color:#174F49!important; font-size:clamp(19px,2.2vw,26px);
  line-height:1.12; font-weight:850; letter-spacing:-.65px;
  margin-top:9px;
}
.brand-tagline {
  color:#668078!important; font-size:12px; font-weight:650;
  letter-spacing:.25px; margin-top:5px;
}
[data-testid="stSidebar"] .brand-wordmark { font-size:17px; margin-top:2px; }
[data-testid="stSidebar"] .brand-tagline { font-size:10px; margin-top:3px; }
.hero-wrap {
  border:1px solid #D5E7DF!important; border-radius:22px; padding:30px 32px;
  background:linear-gradient(118deg,#FFFFFF 0%,#F1F8F4 58%,#E8F5EF 100%)!important;
  box-shadow:0 12px 32px rgba(36,91,71,.08),inset 0 1px 0 #FFFFFF!important;
}
.hero-wrap:after {
  border-color:rgba(36,143,124,.18)!important;
  box-shadow:0 0 0 22px rgba(52,151,124,.035),0 0 0 48px rgba(52,151,124,.025)!important;
}
.hero-kicker { color:#287E72!important; font-size:11px; font-weight:850; letter-spacing:2px; }
.hero-title { color:#173F39!important; font-size:clamp(30px,4vw,45px); }
.hero-copy { color:#526A63!important; font-size:15px; line-height:1.72; }
.trust-chip {
  background:#E8F4EE!important; border:1px solid #CFE4D9!important;
  color:#2A6557!important; border-radius:30px; padding:7px 12px;
}
.section-title { color:#1B4840!important; }
.section-copy { color:#5E746D!important; }
.gtr-card {
  background:linear-gradient(148deg,#FFFFFF,#F8FBF9)!important;
  border:1px solid #DCE9E3!important; border-radius:16px;
  box-shadow:0 7px 22px rgba(31,76,59,.055),inset 0 1px 0 #FFFFFF!important;
}
.gtr-card:hover {
  border-color:#A9D2C1!important;
  box-shadow:0 10px 26px rgba(31,96,68,.09)!important;
}
.gtr-card-label { color:#698078!important; }
.gtr-card-value { color:#174E43!important; }
.gtr-card-foot { color:#647B73!important; }
.gtr-panel {
  background:#FFFFFF!important; border:1px solid #DCE9E3!important;
  box-shadow:0 8px 22px rgba(31,76,59,.055)!important;
}
.gtr-muted { color:#5B706A!important; }
.gtr-warning-card {
  border:1px solid #F0C9C5!important; border-left:4px solid #D45C55!important;
  background:#FFF4F2!important; color:#75413D!important;
}
.gtr-warning-card strong { color:#9E3D37!important; }
.gtr-safe-card {
  border:1px solid #CBE4D1!important; border-left:4px solid #4A9A5B!important;
  background:#F0F8F1!important; color:#365F3E!important;
}
.gtr-safe-card strong { color:#2D7540!important; }
.gtr-origin-note {
  border:1px solid #E8D7B2!important; border-left:4px solid #B9842B!important;
  background:#FFF9ED!important; color:#765A2C!important;
}
div.stButton>button, div.stFormSubmitButton>button, [data-testid="stLinkButton"] a {
  border-radius:11px; min-height:44px; padding:.55rem 1rem;
  font-weight:750; letter-spacing:.1px; transition:all .18s ease;
}
div.stButton>button[kind="primary"], div.stFormSubmitButton>button[kind="primary"],
[data-testid="stLinkButton"] a {
  background:#14786E!important; color:#FFFFFF!important;
  border:1px solid #11695F!important;
  box-shadow:0 5px 14px rgba(20,120,110,.14)!important;
}
div.stButton>button[kind="primary"]:hover, div.stFormSubmitButton>button[kind="primary"]:hover,
[data-testid="stLinkButton"] a:hover {
  background:#0F625A!important; color:#FFFFFF!important;
  transform:translateY(-1px);
  box-shadow:0 8px 19px rgba(20,120,110,.19)!important;
}
div.stButton>button:not([kind="primary"]), div.stFormSubmitButton>button:not([kind="primary"]) {
  background:#FFFFFF!important; color:#28564D!important;
  border:1px solid #C9DDD3!important; box-shadow:none!important;
}
div.stButton>button:not([kind="primary"]):hover, div.stFormSubmitButton>button:not([kind="primary"]):hover {
  background:#F0F7F3!important; color:#174B42!important; border-color:#8FBFA9!important;
}
div.stButton>button:focus-visible, div.stFormSubmitButton>button:focus-visible,
[data-testid="stLinkButton"] a:focus-visible {
  outline:3px solid rgba(190,139,48,.7)!important; outline-offset:3px!important;
}
div.stButton>button:disabled {
  background:#E6EEEA!important; color:#91A39B!important;
  border-color:#D6E2DC!important; box-shadow:none!important;
}
div[data-testid="stTextInput"] input, div[data-testid="stTextArea"] textarea,
div[data-testid="stNumberInput"] input,
div[data-testid="stSelectbox"] input {
  border-radius:10px; border:1px solid #CBDCD3!important;
  background:#FFFFFF!important; color:#173F39!important; min-height:44px;
}
div[data-testid="stTextInput"] input:focus, div[data-testid="stTextArea"] textarea:focus,
div[data-testid="stNumberInput"] input:focus {
  border-color:#4D9C89!important; box-shadow:0 0 0 2px rgba(57,143,117,.14)!important;
}
div[data-testid="stSelectbox"] > div, div[data-testid="stMultiSelect"] > div { border-radius:10px; }
div[data-testid="stAlert"] { border-radius:13px; }
hr { border-color:#DCE8E2!important; }
[data-testid="stSidebar"] [data-testid="stRadio"] label {
  border:1px solid transparent!important; background:transparent!important;
  color:#35584F!important; border-radius:10px!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:hover {
  background:#E2EFE8!important; border-color:#D1E4D9!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {
  background:#DCEDE4!important; border-color:#BBD9C9!important;
  box-shadow:inset 3px 0 0 #378C75,0 4px 12px rgba(31,76,59,.04)!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:before {
  border:1px solid #9DB8AA!important; background:#F7FAF8!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked):before {
  color:#FFFFFF!important; border-color:#378C75!important; background:#378C75!important;
  box-shadow:none!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] > label { color:#668078!important; }
.gtr-status-dot { background:#3D9A6B!important; }
div[data-testid="stExpander"] {
  border:1px solid #DCE8E2!important; border-radius:13px;
  background:#FFFFFF!important;
}
[data-testid="stDataFrame"], [data-testid="stTable"] {
  border:1px solid #DCE8E2; border-radius:10px;
}
@media (max-width:700px) {
  .hero-wrap { padding:23px 20px; border-radius:17px; }
  .hero-title { font-size:31px; }
  .gtr-card { padding:15px; }
}

/* First-visit welcome screen: clear visual layers and reassuring, non-alarmist cues. */
.welcome-hero {
  position:relative;
  padding:28px 30px 22px 34px!important;
  margin-bottom:14px;
  background:
    radial-gradient(circle at 92% 5%,rgba(104,184,160,.22),transparent 31%),
    linear-gradient(118deg,#E7F4ED 0%,#F5F8F4 57%,#EAF2F8 100%)!important;
  border:1px solid #D1E4DA!important;
  border-left:5px solid #348A76!important;
  box-shadow:0 12px 30px rgba(39,91,69,.085)!important;
}
.welcome-hero:after {
  width:190px;height:190px;right:-92px;bottom:-128px;
  border-color:rgba(53,135,117,.18)!important;
  box-shadow:0 0 0 19px rgba(53,135,117,.035),0 0 0 42px rgba(53,135,117,.025)!important;
}
.welcome-hero .hero-kicker {
  display:flex;align-items:center;flex-wrap:wrap;gap:8px;
  width:max-content;max-width:100%;
  padding:6px 10px;border-radius:7px;
  color:#286F63!important;background:#D9ECE3;
  letter-spacing:1.35px;font-size:10px;font-weight:850;
}
.kicker-mark {
  color:#FFFFFF;background:#287C6D;border-radius:4px;
  padding:3px 6px;letter-spacing:1px;font-size:10px;
}
.beta-mark {
  color:#5C6687;background:#E7E8F2;border-radius:4px;
  padding:3px 6px;letter-spacing:.7px;font-size:9px;
}
.welcome-hero .hero-title {
  max-width:950px;margin:15px 0 9px;
  font-size:clamp(32px,4.1vw,47px);
  letter-spacing:-1.3px;line-height:1.12!important;
}
.headline-question { color:#234D44!important; }
.headline-action {
  color:#157568!important;
  background:linear-gradient(transparent 65%,#BFE4D4 65%);
  padding:0 .035em;
}
.welcome-hero .hero-copy {
  max-width:930px;font-size:17px;line-height:1.62;
  color:#425F56!important;
}
.welcome-hero .hero-copy strong { color:#244D43!important;font-weight:850; }
.copy-highlight {
  color:#14786E!important;font-weight:850;
  background:#DDEFE7;border-radius:4px;padding:1px 4px;
}
.welcome-features {
  display:grid;grid-template-columns:repeat(3,minmax(0,1fr));
  gap:11px;margin-top:20px;
}
.welcome-feature {
  min-height:118px;padding:13px 15px 12px;
  border:1px solid transparent;border-radius:12px;
  transition:transform .16s ease,box-shadow .16s ease;
}
.welcome-feature:hover { transform:translateY(-2px);box-shadow:0 7px 18px rgba(39,81,68,.08); }
.feature-link { background:#E4F2EA;border-color:#CFE4D7; }
.feature-message { background:#F0EDF8;border-color:#DED8EE; }
.feature-file { background:#EAF1F8;border-color:#D5E1EE; }
.feature-overline {
  font-size:9px;font-weight:900;letter-spacing:1.05px;
  color:#678078;margin-bottom:7px;
}
.feature-message .feature-overline { color:#756A91; }
.feature-file .feature-overline { color:#5C7590; }
.feature-title {
  font-size:16px;font-weight:850;letter-spacing:-.25px;
  line-height:1.25;color:#204C42;margin-bottom:6px;
}
.feature-message .feature-title { color:#51466F; }
.feature-file .feature-title { color:#3C5974; }
.feature-desc {
  font-size:12px;line-height:1.45;color:#536C63;
}
.feature-message .feature-desc { color:#655D79; }
.feature-file .feature-desc { color:#586E83; }
.welcome-benefits {
  display:flex;flex-wrap:wrap;gap:9px 18px;
  margin-top:14px;padding:10px 13px;
  background:rgba(255,255,255,.66);
  border:1px solid #DCE9E2;border-radius:10px;
}
.welcome-benefits span {
  color:#38695B;font-size:12px;font-weight:750;
}
.welcome-benefits span:first-letter { color:#328B68; }
.welcome-note {
  margin-top:13px;padding:9px 12px;
  border-left:3px solid #8B9CB7;border-radius:0 8px 8px 0;
  background:rgba(237,242,248,.86);color:#54677A;
  font-size:12px;line-height:1.5;
}
.welcome-note b { color:#405A73; }

/* The privacy disclosure is a distinct, cool-blue layer beneath the green welcome panel. */
div[data-testid="stExpander"] {
  background:#F9FBFD!important;
  border:1px solid #D7E3EC!important;
  border-radius:14px!important;
  box-shadow:0 5px 16px rgba(48,80,103,.045)!important;
  overflow:hidden;
}
div[data-testid="stExpander"] summary {
  background:#EAF1F7!important;
  color:#35566C!important;
  padding:12px 16px!important;
  font-weight:750!important;
}
div[data-testid="stExpander"] summary:hover { background:#E2ECF4!important; }
div[data-testid="stExpander"] [data-testid="stMarkdownContainer"] {
  color:#516773!important;
}
div[data-testid="stExpander"] [data-testid="stMarkdownContainer"] ul {
  margin-top:7px!important;
  margin-bottom:7px!important;
  padding-left:1.2rem!important;
}
div[data-testid="stExpander"] [data-testid="stMarkdownContainer"] li {
  color:#536A75!important;
  font-size:13px!important;
  line-height:1.42!important;
  margin-bottom:4px!important;
}
div[data-testid="stExpander"] [data-testid="stMarkdownContainer"] li::marker {
  color:#4D9A91;
}

/* The caution banner is deliberately warm so it is distinct, but not alarming. */
div[data-testid="stAlert"][data-baseweb="notification"] {
  background:#FFF7E9!important;
  border:1px solid #F0DEB8!important;
  border-left:4px solid #D1A04D!important;
  color:#735B32!important;
  border-radius:11px!important;
  padding:10px 14px!important;
}
div[data-testid="stAlert"] [data-testid="stMarkdownContainer"] p {
  color:#735B32!important;
  font-size:13px!important;
  line-height:1.45!important;
  margin:0!important;
}

/* User acknowledgement is its own soft lavender layer; primary action remains teal. */
div[data-testid="stCheckbox"] {
  background:#F0F1F8!important;
  border:1px solid #DADDEC!important;
  border-radius:10px!important;
  padding:10px 13px!important;
  margin-top:8px!important;
  margin-bottom:8px!important;
}
div[data-testid="stCheckbox"] label,
div[data-testid="stCheckbox"] label p {
  color:#4E5971!important;
  font-size:13px!important;
  line-height:1.45!important;
}
div[data-testid="stCheckbox"] input:checked + span { background:#557E87!important; }
div.stButton>button[kind="primary"] {
  min-height:48px!important;
  font-size:15px!important;
  letter-spacing:.15px!important;
}

/* Tighter first-visit spacing keeps the continue action in view sooner. */
div[data-testid="stExpander"] { margin-bottom:10px!important; }
.welcome-hero .hero-title { line-height:1.14!important; }
@media (max-width:700px) {
  .welcome-hero { padding:21px 18px!important; }
  .welcome-features { grid-template-columns:1fr;gap:8px;margin-top:15px; }
  .welcome-feature { min-height:auto;padding:11px 13px; }
  .welcome-hero .hero-copy { font-size:15px; }
  .welcome-benefits { gap:7px 12px; }
  .welcome-benefits span { font-size:11px; }
  .welcome-note { font-size:11px; }
}

/* GTR readability pass — stronger text contrast, consistent type scale and visible actions. */
:root {
  --gtr-ink:#263D36;
  --gtr-body:#354F47;
  --gtr-secondary:#4B625A;
  --gtr-muted-strong:#52675F;
  --gtr-brand:#12685F;
}
html, body, .stApp, .stApp * {
  font-family:Inter,"Segoe UI",Roboto,Arial,sans-serif;
}
/* Preserve Streamlit's Material Symbols font: the global body font must not turn
   icon ligatures such as keyboard_arrow_right into visible text. */
.stApp [data-testid="stExpander"] summary [data-testid="stIconMaterial"] {
  display:inline-flex!important;
  align-items:center!important;
  justify-content:center!important;
  flex:0 0 20px!important;
  width:20px!important;
  height:20px!important;
  margin:0 7px 0 0!important;
  padding:0!important;
  overflow:hidden!important;
  font-family:"Material Symbols Rounded","Material Symbols Outlined",sans-serif!important;
  font-size:0!important;
  line-height:1!important;
  letter-spacing:normal!important;
  text-transform:none!important;
}
.stApp [data-testid="stExpander"] summary [data-testid="stIconMaterial"]::after {
  content:"›";
  display:block;
  font-family:Arial,sans-serif;
  font-size:22px;
  font-weight:700;
  line-height:1;
  color:currentColor;
  transform:rotate(0deg);
}
.stApp [data-testid="stExpander"] summary[aria-expanded="true"] [data-testid="stIconMaterial"]::after {
  transform:rotate(90deg);
}
.stApp {
  color:var(--gtr-ink)!important;
  font-size:16px!important;
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
}
/* Standard body copy: dark enough to read without making the page feel harsh. */
.stApp [data-testid="stMarkdownContainer"] p,
.stApp [data-testid="stMarkdownContainer"] li,
.stApp [data-testid="stMarkdownContainer"] blockquote,
.stApp [data-testid="stText"] p,
.stApp .stMarkdown p {
  color:var(--gtr-body)!important;
  font-size:16px!important;
  line-height:1.62!important;
  font-weight:450;
}
.stApp [data-testid="stCaptionContainer"],
.stApp [data-testid="stCaptionContainer"] *,
.stApp small,
.stApp .stCaption {
  color:var(--gtr-muted-strong)!important;
  font-size:14px!important;
  line-height:1.5!important;
  font-weight:500!important;
  opacity:1!important;
}
.stApp [data-testid="stWidgetLabel"],
.stApp [data-testid="stWidgetLabel"] *,
.stApp [data-testid="stMarkdownContainer"] strong,
.stApp b,
.stApp strong {
  color:#263F37!important;
}
.stApp h1 { color:#183F37!important;font-size:2.35rem!important;line-height:1.18!important;font-weight:780!important; }
.stApp h2 { color:#1D493F!important;font-size:1.75rem!important;line-height:1.24!important;font-weight:760!important; }
.stApp h3 { color:#244E43!important;font-size:1.35rem!important;line-height:1.3!important;font-weight:740!important; }
.stApp h4,.stApp h5,.stApp h6 { color:#31584D!important;font-weight:720!important; }
.stApp label,.stApp [data-testid="stWidgetLabel"] p {
  color:#354F47!important;
  font-size:14.5px!important;
  line-height:1.5!important;
  font-weight:600!important;
  opacity:1!important;
}
.stApp [data-testid="stMarkdownContainer"] a,
.stApp a {
  color:#12685F!important;
  text-decoration-color:#76A99A;
  text-underline-offset:2px;
  font-weight:650;
}
.stApp [data-testid="stMarkdownContainer"] a:hover,
.stApp a:hover { color:#0C514A!important; }

/* Button labels must remain high contrast inside Streamlit's nested button markup. */
.stApp div[data-testid="stButton"] > button,
.stApp div[data-testid="stFormSubmitButton"] > button,
.stApp div[data-testid="stDownloadButton"] > button,
.stApp button[data-testid="stBaseButton-primary"],
.stApp button[data-testid="stBaseButton-secondary"],
.stApp [data-testid="stLinkButton"] a {
  min-height:46px!important;
  border-radius:11px!important;
  font-size:15px!important;
  line-height:1.3!important;
  font-weight:750!important;
  letter-spacing:.05px!important;
  opacity:1!important;
  text-shadow:none!important;
}
.stApp div[data-testid="stButton"] > button[kind="primary"],
.stApp div[data-testid="stFormSubmitButton"] > button[kind="primary"],
.stApp div[data-testid="stDownloadButton"] > button[kind="primary"],
.stApp button[data-testid="stBaseButton-primary"],
.stApp [data-testid="stLinkButton"] a {
  background:#12685F!important;
  background-image:none!important;
  border:1px solid #0F5B53!important;
  color:#FFFFFF!important;
  box-shadow:0 5px 14px rgba(18,104,95,.16)!important;
}
.stApp div[data-testid="stButton"] > button[kind="primary"] *,
.stApp div[data-testid="stFormSubmitButton"] > button[kind="primary"] *,
.stApp div[data-testid="stDownloadButton"] > button[kind="primary"] *,
.stApp button[data-testid="stBaseButton-primary"] *,
.stApp [data-testid="stLinkButton"] a * {
  color:#FFFFFF!important;
  opacity:1!important;
}
.stApp div[data-testid="stButton"] > button[kind="primary"]:hover,
.stApp div[data-testid="stFormSubmitButton"] > button[kind="primary"]:hover,
.stApp button[data-testid="stBaseButton-primary"]:hover,
.stApp [data-testid="stLinkButton"] a:hover {
  background:#0D564E!important;
  border-color:#0B4D46!important;
  color:#FFFFFF!important;
  transform:translateY(-1px);
  box-shadow:0 8px 18px rgba(18,104,95,.20)!important;
}
.stApp div[data-testid="stButton"] > button:not([kind="primary"]),
.stApp div[data-testid="stFormSubmitButton"] > button:not([kind="primary"]),
.stApp div[data-testid="stDownloadButton"] > button:not([kind="primary"]),
.stApp button[data-testid="stBaseButton-secondary"] {
  background:#FFFFFF!important;
  background-image:none!important;
  border:1px solid #B8CDC3!important;
  color:#294B40!important;
}
.stApp div[data-testid="stButton"] > button:not([kind="primary"]) *,
.stApp div[data-testid="stFormSubmitButton"] > button:not([kind="primary"]) *,
.stApp div[data-testid="stDownloadButton"] > button:not([kind="primary"]) *,
.stApp button[data-testid="stBaseButton-secondary"] * {
  color:#294B40!important;
  opacity:1!important;
}
.stApp div[data-testid="stButton"] > button:disabled,
.stApp div[data-testid="stFormSubmitButton"] > button:disabled,
.stApp button[data-testid^="stBaseButton-"]:disabled {
  background:#E4ECE8!important;
  border-color:#CFDCD5!important;
  color:#596B64!important;
  opacity:1!important;
  box-shadow:none!important;
}
.stApp div[data-testid="stButton"] > button:disabled *,
.stApp div[data-testid="stFormSubmitButton"] > button:disabled * {
  color:#596B64!important;
  opacity:1!important;
}

/* Sidebar text and navigation labels are readable at normal zoom. */
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
[data-testid="stSidebar"] [data-testid="stCaptionContainer"],
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] *,
[data-testid="stSidebar"] [data-testid="stRadio"] label {
  color:#3F5A50!important;
  font-size:14px!important;
  line-height:1.5!important;
  font-weight:550!important;
  opacity:1!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] > label {
  color:#47665A!important;
  font-size:11px!important;
  font-weight:850!important;
  letter-spacing:1.6px!important;
}

/* Home-page cards: headings and descriptions have a stronger visual hierarchy. */
.stApp [data-testid="stVerticalBlockBorderWrapper"] p {
  color:#3D554C!important;
  font-size:15px!important;
  line-height:1.55!important;
}
.stApp [data-testid="stVerticalBlockBorderWrapper"] strong,
.stApp [data-testid="stVerticalBlockBorderWrapper"] b {
  color:#24483D!important;
  font-weight:750!important;
}
.stApp .hero-copy { color:#3E5B51!important;font-size:17px!important;line-height:1.65!important; }
.stApp .hero-kicker { color:#226E61!important;font-size:11px!important;font-weight:850!important; }
.stApp .section-copy { color:#4B625A!important;font-size:14px!important; }
.stApp .gtr-card-label { color:#526B61!important;font-size:12px!important; }
.stApp .gtr-card-foot { color:#4B625A!important;font-size:13px!important;line-height:1.5!important; }
.stApp .gtr-muted { color:#4B625A!important; }

/* Welcome screen feature cards: readable small copy and confident headings. */
.welcome-feature .feature-overline { color:#4C665C!important;font-size:10px!important; }
.welcome-feature .feature-title { font-size:17px!important;font-weight:800!important; }
.welcome-feature .feature-desc { color:#40584F!important;font-size:13.5px!important;line-height:1.5!important; }
.welcome-benefits span { color:#2F5F50!important;font-size:13px!important;font-weight:750!important; }
.welcome-note { color:#41596B!important;font-size:13px!important;line-height:1.55!important; }
.welcome-note b { color:#314E65!important; }
.welcome-hero .hero-copy { color:#354F47!important;font-size:18px!important;line-height:1.62!important; }
.headline-question { color:#1F493F!important; }
.headline-action { color:#0F685D!important; }

/* Controls, notices and tables: keep supporting text legible, not washed out. */
.stApp [data-testid="stExpander"] summary,
.stApp [data-testid="stExpander"] summary *,
.stApp [data-testid="stExpander"] [data-testid="stMarkdownContainer"] li {
  color:#3E5860!important;
  font-size:14px!important;
  line-height:1.55!important;
}
.stApp [data-testid="stAlert"] p,
.stApp [data-testid="stAlert"] span {
  color:inherit!important;
  font-size:14px!important;
  font-weight:550!important;
  opacity:1!important;
}
.stApp [data-testid="stDataFrame"],
.stApp [data-testid="stTable"] { color:#263D36!important; }
.stApp [data-testid="stDataFrame"] *,
.stApp [data-testid="stTable"] * { color:#30483F!important; }
.stApp [data-testid="stTextInput"] input,
.stApp [data-testid="stTextArea"] textarea,
.stApp [data-testid="stNumberInput"] input,
.stApp [data-testid="stSelectbox"] input {
  color:#263D36!important;
  font-size:15px!important;
}
.stApp [data-testid="stTextInput"] input::placeholder,
.stApp [data-testid="stTextArea"] textarea::placeholder {
  color:#6A7D75!important;
  opacity:1!important;
}
@media (max-width:700px) {
  .stApp [data-testid="stMarkdownContainer"] p,
  .stApp [data-testid="stCaptionContainer"],
  .stApp [data-testid="stCaptionContainer"] * { font-size:14px!important; }
  .stApp .welcome-hero .hero-copy { font-size:15.5px!important; }
  .stApp div[data-testid="stButton"] > button { min-height:48px!important; }
}


/* Small national identity marker, consistently shown beside the GTR name. */
.brand-country {
  display:inline-block;
  margin-left:5px;
  padding:2px 5px;
  border-radius:4px;
  background:#F0F5EF;
  color:#23624F!important;
  border:1px solid #D6E5D9;
  font-size:9px;
  line-height:1.3;
  font-weight:850;
  letter-spacing:.75px;
  vertical-align:1px;
  white-space:nowrap;
}
[data-testid="stSidebar"] .brand-country {
  font-size:8px;
  padding:1px 4px;
  margin-left:3px;
}


/* GTR INDIA — balanced saffron, ivory, green and Ashoka navy identity. */
:root {
  color-scheme:light;
  --gtr-bg:#F8F7F2;
  --gtr-panel:#FFFFFF;
  --gtr-panel-2:#F1F3F5;
  --gtr-line:#DDE2E4;
  --gtr-ink:#20364A;
  --gtr-body:#3D4F5D;
  --gtr-muted:#586977;
  --gtr-saffron:#E88A2E;
  --gtr-saffron-pale:#FFF3E4;
  --gtr-navy:#234F72;
  --gtr-navy-pale:#EDF3F8;
  --gtr-green:#27734C;
  --gtr-green-pale:#EEF5EF;
}
html,body,[data-testid="stAppViewContainer"] { background:#F8F7F2!important; }
.stApp {
  background:
    radial-gradient(ellipse at 95% 0%,rgba(232,138,46,.075),transparent 30%),
    radial-gradient(ellipse at 5% 58%,rgba(35,79,114,.045),transparent 32%),
    linear-gradient(140deg,#FAF8F2 0%,#F7F8F6 52%,#F2F6F2 100%)!important;
  color:#20364A!important;
}
.stApp h1,.stApp h2,.stApp h3,.stApp h4,.stApp h5,.stApp h6 {
  color:#203B55!important;
}
.stApp [data-testid="stMarkdownContainer"] p,
.stApp [data-testid="stMarkdownContainer"] li,
.stApp [data-testid="stCaptionContainer"],
.stApp [data-testid="stCaptionContainer"] *,
.stApp label,.stApp [data-testid="stWidgetLabel"] * {
  color:#3D4F5D!important;
  opacity:1!important;
}
.stApp [data-testid="stCaptionContainer"],
.stApp [data-testid="stCaptionContainer"] * {
  color:#586977!important;
}
[data-testid="stHeader"] { background:rgba(250,249,245,.94)!important; }
[data-testid="stSidebar"] {
  background:linear-gradient(180deg,#F7F3E9 0%,#F4F6F4 52%,#EEF3F6 100%)!important;
  border-right:1px solid #D9E0E1!important;
}
[data-testid="stSidebar"] * { color:#263F55!important; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
[data-testid="stSidebar"] [data-testid="stCaptionContainer"],
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] *,
[data-testid="stSidebar"] [data-testid="stRadio"] label {
  color:#3B5265!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {
  background:#FFF0DD!important;
  border-color:#F0C995!important;
  box-shadow:inset 4px 0 0 #E88A2E,0 4px 12px rgba(68,81,91,.045)!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:before {
  border-color:#9BAAB4!important;background:#FFFFFF!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked):before {
  border-color:#234F72!important;background:#234F72!important;color:#FFFFFF!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] > label { color:#234F72!important; }
.brand-wordmark { color:#1E3D59!important; }
.brand-tagline { color:#536778!important; }
.brand-country {
  color:#8B4D13!important;
  background:#FFF0DD!important;
  border:1px solid #F0D0A7!important;
}
.hero-wrap {
  background:linear-gradient(115deg,#FFF7EB 0%,#FFFFFF 52%,#F0F4F7 100%)!important;
  border:1px solid #E5DCCF!important;
  box-shadow:0 12px 30px rgba(45,58,69,.075)!important;
}
.hero-kicker { color:#9A5A1C!important; }
.hero-title { color:#203B55!important; }
.hero-copy { color:#405566!important; }
.trust-chip {
  background:#F2F4F5!important;
  border:1px solid #DDE3E5!important;
  color:#29465E!important;
}
.section-title { color:#203B55!important; }
.section-copy { color:#526574!important; }
.gtr-card {
  background:#FFFFFF!important;border:1px solid #DDE3E5!important;
  box-shadow:0 7px 22px rgba(34,55,72,.055)!important;
}
.gtr-card-label { color:#526777!important; }
.gtr-card-value { color:#203B55!important; }
.gtr-card-foot { color:#4D6170!important; }
.gtr-panel {
  background:#FFFFFF!important;border:1px solid #D9E0E3!important;
  box-shadow:0 8px 22px rgba(34,55,72,.055)!important;
}
.gtr-muted { color:#526574!important; }

/* Three welcoming feature cards echo the three flag colours without overusing green. */
.feature-link { background:#FFF2E2!important;border-color:#F0D9BE!important; }
.feature-message { background:#EFF3F8!important;border-color:#D8E1EC!important; }
.feature-file { background:#EEF5EF!important;border-color:#D5E4D7!important; }
.feature-overline { color:#895B31!important; }
.feature-message .feature-overline { color:#4F6982!important; }
.feature-file .feature-overline { color:#456B50!important; }
.feature-title { color:#7D4A1F!important; }
.feature-message .feature-title { color:#234F72!important; }
.feature-file .feature-title { color:#276141!important; }
.feature-desc { color:#574D43!important; }
.feature-message .feature-desc { color:#42596E!important; }
.feature-file .feature-desc { color:#455E4B!important; }
.headline-question { color:#203B55!important; }
.headline-action {
  color:#A95E18!important;
  background:linear-gradient(transparent 66%,#F6D5AE 66%)!important;
}
.copy-highlight {
  color:#234F72!important;background:#E7EEF5!important;
}
.welcome-benefits {
  background:#FFFFFF!important;
  border:1px solid #E0E4E4!important;
}
.welcome-benefits span { color:#294D66!important; }
.welcome-benefits span:first-child { color:#A65C1D!important; }
.welcome-benefits span:last-child { color:#286244!important; }
.welcome-note {
  background:#EDF2F6!important;border-left-color:#234F72!important;
  color:#455A6B!important;
}
.welcome-note b { color:#203F5B!important; }

/* Tricolour top ribbon, used on the first-visit hero card. */
.tricolour-hero {
  border-top:1px solid #D8DFE0!important;
  border-left:4px solid #E88A2E!important;
}
.tricolour-hero:before {
  content:"";position:absolute;left:0;right:0;top:0;height:6px;
  background:linear-gradient(90deg,#E88A2E 0 33.333%,#FFFFFF 33.333% 66.666%,#27734C 66.666% 100%);
  box-shadow:0 1px 0 rgba(35,79,114,.12);
  pointer-events:none;
}
.tricolour-hero .hero-kicker {
  background:#FFF0DD!important;color:#905216!important;
  border:1px solid #F0D0A7!important;
}
.tricolour-hero .kicker-mark {
  background:#234F72!important;color:#FFFFFF!important;
}
.tricolour-hero .beta-mark {
  background:#EDF2F6!important;color:#405B72!important;
  border:1px solid #D8E2E8!important;
}

/* Strong, clear action colour: Ashoka navy, not a field of green buttons. */
.stApp div[data-testid="stButton"]>button[kind="primary"],
.stApp div[data-testid="stFormSubmitButton"]>button[kind="primary"],
.stApp button[data-testid="stBaseButton-primary"],
.stApp [data-testid="stLinkButton"] a {
  background:#234F72!important;background-image:none!important;
  border:1px solid #1A4161!important;color:#FFFFFF!important;
  box-shadow:0 5px 14px rgba(35,79,114,.16)!important;
}
.stApp div[data-testid="stButton"]>button[kind="primary"] *,
.stApp div[data-testid="stFormSubmitButton"]>button[kind="primary"] *,
.stApp button[data-testid="stBaseButton-primary"] *,
.stApp [data-testid="stLinkButton"] a * { color:#FFFFFF!important;opacity:1!important; }
.stApp div[data-testid="stButton"]>button[kind="primary"]:hover,
.stApp div[data-testid="stFormSubmitButton"]>button[kind="primary"]:hover,
.stApp button[data-testid="stBaseButton-primary"]:hover,
.stApp [data-testid="stLinkButton"] a:hover {
  background:#173D5B!important;color:#FFFFFF!important;
}
.stApp div[data-testid="stButton"]>button:not([kind="primary"]),
.stApp div[data-testid="stFormSubmitButton"]>button:not([kind="primary"]),
.stApp button[data-testid="stBaseButton-secondary"] {
  background:#FFFFFF!important;border:1px solid #C9D3D9!important;color:#29465E!important;
}
.stApp div[data-testid="stButton"]>button:not([kind="primary"]) *,
.stApp div[data-testid="stFormSubmitButton"]>button:not([kind="primary"]) *,
.stApp button[data-testid="stBaseButton-secondary"] * { color:#29465E!important;opacity:1!important; }
.stApp div[data-testid="stButton"]>button:disabled,
.stApp div[data-testid="stFormSubmitButton"]>button:disabled {
  background:#E9ECEB!important;color:#61717A!important;border-color:#D5DCDD!important;opacity:1!important;
}
.stApp div[data-testid="stButton"]>button:disabled * { color:#61717A!important;opacity:1!important; }

/* Distinct report states: saffron for caution, navy for information, green for recommended actions. */
.gtr-warning-card { background:#FFF3E7!important;border-color:#EFCFAE!important;color:#704A2C!important; }
.gtr-warning-card strong { color:#9D5216!important; }
.gtr-safe-card { background:#EEF5EF!important;border-color:#CFE0D2!important;color:#365A43!important; }
.gtr-safe-card strong { color:#286141!important; }
.gtr-origin-note { background:#FFF7E9!important;border-color:#EAD7B9!important;color:#695331!important; }
div[data-testid="stAlert"][data-baseweb="notification"] {
  background:#FFF7EA!important;border-color:#EDD7B9!important;border-left:4px solid #E88A2E!important;
  color:#6B512F!important;
}
div[data-testid="stExpander"] {
  background:#FFFFFF!important;border:1px solid #DCE3E6!important;
}
div[data-testid="stExpander"] summary {
  background:#EDF2F6!important;color:#234F72!important;
}
div[data-testid="stExpander"] summary:hover { background:#E5EDF4!important; }
div[data-testid="stCheckbox"] {
  background:#FFF4E8!important;border-color:#EBD5BC!important;
}
div[data-testid="stCheckbox"] label,div[data-testid="stCheckbox"] label p { color:#354E62!important; }
.stApp [data-testid="stTextInput"] input,
.stApp [data-testid="stTextArea"] textarea,
.stApp [data-testid="stNumberInput"] input,
.stApp [data-testid="stSelectbox"] input {
  background:#FFFFFF!important;color:#20364A!important;border-color:#C8D4DA!important;
}
.stApp [data-testid="stTextInput"] input:focus,
.stApp [data-testid="stTextArea"] textarea:focus,
.stApp [data-testid="stNumberInput"] input:focus {
  border-color:#234F72!important;box-shadow:0 0 0 2px rgba(35,79,114,.14)!important;
}
hr { border-color:#DCE2E4!important; }
.gtr-status-dot { background:#27734C!important; }
@media(max-width:700px) {
  .welcome-hero .hero-title { font-size:31px!important; }
  .welcome-hero .hero-copy { font-size:15px!important; }
  .welcome-features { grid-template-columns:1fr!important; }
}


/* Homepage launcher thumbnails — visual navigation replaces the text-only sidebar menu. */
.gtr-launcher {
  min-height:205px;
  padding:14px 13px 13px;
  border:1px solid #D9E0E3;
  border-radius:14px;
  background:#FFFFFF;
  display:flex;
  flex-direction:column;
  transition:transform .16s ease,box-shadow .16s ease,border-color .16s ease;
}
.gtr-launcher:hover {
  transform:translateY(-2px);
  box-shadow:0 8px 22px rgba(32,54,74,.09);
}
.launcher-thumb {
  width:68px;height:62px;
  display:flex;align-items:center;justify-content:center;
  border-radius:13px;
  font-size:37px;line-height:1;
  margin-bottom:12px;
  background:rgba(255,255,255,.7);
  box-shadow:inset 0 0 0 1px rgba(35,58,78,.07);
}
.launcher-eyebrow {
  font-size:10px;font-weight:850;letter-spacing:1.2px;
  line-height:1.35;margin-bottom:5px;
}
.launcher-title {
  font-size:20px;font-weight:850;line-height:1.2;
  letter-spacing:-.35px;margin-bottom:6px;
}
.launcher-description {
  font-size:13px;line-height:1.48;font-weight:500;
}
.gtr-launcher.tile-saffron { background:linear-gradient(145deg,#FFF3E3,#FFFAF4);border-color:#EFD5B8; }
.gtr-launcher.tile-saffron .launcher-thumb { background:#FBE3C8; }
.gtr-launcher.tile-saffron .launcher-eyebrow { color:#96581E; }
.gtr-launcher.tile-saffron .launcher-title { color:#754219; }
.gtr-launcher.tile-saffron .launcher-description { color:#5E4B3B; }
.gtr-launcher.tile-navy { background:linear-gradient(145deg,#EDF3F8,#F8FAFC);border-color:#D3E0EA; }
.gtr-launcher.tile-navy .launcher-thumb { background:#DDE8F1; }
.gtr-launcher.tile-navy .launcher-eyebrow { color:#3F607D; }
.gtr-launcher.tile-navy .launcher-title { color:#234F72; }
.gtr-launcher.tile-navy .launcher-description { color:#475D70; }
.gtr-launcher.tile-green { background:linear-gradient(145deg,#EEF5EF,#F8FBF8);border-color:#D3E3D5; }
.gtr-launcher.tile-green .launcher-thumb { background:#DDEBDE; }
.gtr-launcher.tile-green .launcher-eyebrow { color:#3F704C; }
.gtr-launcher.tile-green .launcher-title { color:#286141; }
.gtr-launcher.tile-green .launcher-description { color:#49614F; }
.gtr-launcher-small { min-height:174px;padding:12px 11px 11px;border-radius:12px; }
.gtr-launcher-small .launcher-thumb { width:52px;height:48px;font-size:28px;margin-bottom:9px; }
.gtr-launcher-small .launcher-eyebrow { font-size:9px;letter-spacing:.8px; }
.gtr-launcher-small .launcher-title { font-size:16px;line-height:1.22; }
.gtr-launcher-small .launcher-description { font-size:12px;line-height:1.42; }
.gtr-launcher.tile-help { background:#FFF2E5;border-color:#EFD5BC; }
.tile-help .launcher-thumb { background:#FBE5CC; }
.tile-help .launcher-eyebrow,.tile-help .launcher-title { color:#874C1C; }
.tile-help .launcher-description { color:#634F3C; }
.gtr-launcher.tile-history { background:#EEF3F8;border-color:#D7E0EB; }
.tile-history .launcher-thumb { background:#DEE8F1; }
.tile-history .launcher-eyebrow,.tile-history .launcher-title { color:#315675; }
.tile-history .launcher-description { color:#4D6173; }
.gtr-launcher.tile-plans { background:#F5F1E8;border-color:#E8DECB; }
.tile-plans .launcher-thumb { background:#ECE3D1; }
.tile-plans .launcher-eyebrow,.tile-plans .launcher-title { color:#70562F; }
.tile-plans .launcher-description { color:#625744; }
.gtr-launcher.tile-more { background:#EFF2F4;border-color:#DBE1E4; }
.tile-more .launcher-thumb { background:#E2E8EB; }
.tile-more .launcher-eyebrow,.tile-more .launcher-title { color:#425B6A; }
.tile-more .launcher-description { color:#51636D; }
.gtr-launcher.tile-owner { background:#F0F3F6;border-color:#D8E0E7;min-height:auto; }
.tile-owner .launcher-thumb { background:#E1E8EE; }
.tile-owner .launcher-eyebrow,.tile-owner .launcher-title { color:#234F72; }
.tile-owner .launcher-description { color:#4E6274; }
@media(max-width:1050px) {
  .gtr-launcher-small { min-height:190px; }
}
@media(max-width:750px) {
  .gtr-launcher { min-height:180px; }
  .gtr-launcher-small { min-height:155px; }
  .launcher-title { font-size:18px; }
}
@media(max-width:600px) {
  .gtr-launcher-small { min-height:140px; }
  .gtr-launcher-small .launcher-title { font-size:15px; }
}


/* Custom illustrated dashboard thumbnails. */
.gtr-launcher .launcher-art {
  display:flex;align-items:center;justify-content:center;
  width:100%;height:142px;overflow:hidden;
  border-radius:11px;margin:0 0 13px;
  background:rgba(255,255,255,.62);
  border:1px solid rgba(35,79,114,.07);
}
.gtr-launcher .launcher-art svg {
  display:block;width:100%;height:100%;
}
.gtr-launcher-small .launcher-art {
  height:102px;margin-bottom:10px;border-radius:10px;
}
.gtr-launcher-small .launcher-title { font-size:16px; }
.gtr-launcher.tile-owner .launcher-art { max-width:420px;height:126px; }
@media(max-width:750px) {
  .gtr-launcher .launcher-art { height:126px; }
  .gtr-launcher-small .launcher-art { height:110px; }
}
@media(max-width:600px) {
  .gtr-launcher-small .launcher-art { height:98px; }
}


/* GTR India masthead: a refined tricolour ribbon and India Gate skyline. */
.india-masthead {
  position:relative;min-height:92px;overflow:hidden;
  display:flex;align-items:center;
  margin:2px 0 16px;
  padding:13px 20px;
  border:1px solid #E2E3DE;border-radius:16px;
  background:linear-gradient(100deg,#FFF9F0 0%,#FFFFFF 52%,#F1F6F1 100%);
  box-shadow:0 6px 18px rgba(38,57,73,.045);
}
.india-masthead-copy {
  position:relative;z-index:2;display:flex;flex-direction:column;gap:5px;
  max-width:44%;
}
.india-masthead-kicker {
  color:#234F72;font-size:11px;font-weight:900;letter-spacing:1.25px;
}
.india-masthead-caption {
  color:#4B5E6B;font-size:13px;font-weight:600;
}
.india-masthead svg {
  position:absolute;right:0;top:0;width:65%;height:100%;
  opacity:.98;pointer-events:none;
}
.india-masthead.compact { min-height:72px;margin-top:0;margin-bottom:12px;padding:9px 16px; }
.india-masthead.compact .india-masthead-kicker { font-size:10px; }
.india-masthead.compact .india-masthead-caption { font-size:12px; }
.home-hero {
  background:linear-gradient(112deg,#FFF4E6 0%,#FFFFFF 53%,#EFF4F8 100%)!important;
  border-top:4px solid transparent!important;
  border-image:linear-gradient(90deg,#E88A2E 0 33%,#FFFFFF 33% 66%,#27734C 66% 100%) 1!important;
}
.home-headline-accent {
  color:#234F72!important;
  background:linear-gradient(transparent 70%,#E9EFF4 70%);
}
.home-hero .hero-title { color:#193B58!important; }
.home-hero .hero-copy { color:#405463!important; }
.home-hero .trust-chip { background:#FFFFFF!important;border-color:#D9E1E4!important;color:#294A62!important; }
.gtr-launcher-primary {
  display:grid!important;
  grid-template-columns:minmax(0,1fr) minmax(0,1.08fr);
  grid-template-rows:auto auto 1fr;
  column-gap:8px;
  align-items:center;
  min-height:228px!important;
}
.gtr-launcher-primary .launcher-art {
  grid-column:2;grid-row:1/4;
  height:185px!important;margin:0!important;
  background:transparent!important;border:0!important;
}
.gtr-launcher-primary .launcher-eyebrow { grid-column:1;grid-row:1;align-self:end; }
.gtr-launcher-primary .launcher-title { grid-column:1;grid-row:2;font-size:21px!important; }
.gtr-launcher-primary .launcher-description { grid-column:1;grid-row:3;align-self:start; }
.gtr-launcher-primary .launcher-art svg { width:100%;height:100%; }
.gtr-launcher-small .launcher-art { background:rgba(255,255,255,.56)!important; }
.gtr-launcher-primary.tile-saffron { background:linear-gradient(125deg,#FFF0DD,#FCE2C6)!important; }
.gtr-launcher-primary.tile-navy { background:linear-gradient(125deg,#EAF2F8,#DCE8F2)!important; }
.gtr-launcher-primary.tile-green { background:linear-gradient(125deg,#EDF5EA,#DBEBDD)!important; }
@media(max-width:900px) {
  .india-masthead-copy { max-width:54%; }
  .india-masthead svg { width:55%; }
  .gtr-launcher-primary { min-height:215px!important;grid-template-columns:1fr 1fr; }
  .gtr-launcher-primary .launcher-art { height:155px!important; }
}
@media(max-width:650px) {
  .india-masthead { min-height:72px;padding:10px 12px; }
  .india-masthead-copy { max-width:68%; }
  .india-masthead-kicker { font-size:9px;letter-spacing:.8px; }
  .india-masthead-caption { font-size:11px; }
  .india-masthead svg { width:44%;opacity:.68; }
  .gtr-launcher-primary { min-height:190px!important; }
  .gtr-launcher-primary .launcher-art { height:125px!important; }
  .gtr-launcher-primary .launcher-title { font-size:18px!important; }
}


/* High-clarity, glossy cover screen with real Google sign-in controls. */
.gtr-cover-hero {
  position:relative;overflow:hidden;
  margin:0 0 14px;padding:22px 24px 18px;
  border:1px solid #E4E8EC;border-radius:20px;
  background:linear-gradient(112deg,#FFFFFF 0%,#FFF8F0 48%,#F4F8FC 100%);
  box-shadow:0 8px 24px rgba(22,49,77,.07);
}
.gtr-cover-hero:after {
  content:"";position:absolute;right:-70px;top:-105px;width:230px;height:230px;
  border-radius:50%;border:18px solid rgba(232,138,46,.10);
  box-shadow:0 0 0 18px rgba(39,115,76,.045),0 0 0 38px rgba(35,79,114,.03);
  pointer-events:none;
}
.gtr-cover-kicker {
  display:inline-flex;align-items:center;
  padding:6px 10px;border-radius:999px;
  background:#F0F5F8;color:#234F72;
  font-size:10px;font-weight:900;letter-spacing:1.1px;
}
.gtr-cover-title {
  position:relative;z-index:1;margin:12px 0 7px;
  color:#142E50;font-size:clamp(26px,3.15vw,39px);
  font-weight:950;line-height:1.12;letter-spacing:-1.1px;
}
.cover-saffron { color:#E65D16; }
.cover-green { color:#16804B; }
.gtr-cover-subtitle {
  max-width:880px;color:#293F55;
  font-size:15px;font-weight:560;line-height:1.5;
}
.gtr-cover-trust {
  display:flex;flex-wrap:wrap;gap:8px;margin-top:13px;
}
.gtr-cover-trust span {
  padding:6px 10px;border:1px solid #DCE6E9;border-radius:999px;
  background:rgba(255,255,255,.88);color:#31576C;
  font-size:11px;font-weight:800;
  box-shadow:0 2px 7px rgba(24,53,72,.035);
}
.gtr-cover-primary-grid {
  display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:11px;
}
.gtr-cover-primary {
  position:relative;overflow:hidden;display:flex;flex-direction:column;
  min-height:244px;padding:13px 14px 12px;border:1px solid transparent;
  border-radius:18px;box-shadow:0 8px 18px rgba(24,44,64,.10);
  transition:transform .16s ease,box-shadow .16s ease;
}
.gtr-cover-primary:hover,.gtr-cover-secondary:hover {
  transform:translateY(-2px);box-shadow:0 12px 24px rgba(24,44,64,.14);
}
.cover-link { background:linear-gradient(135deg,#E95613 0%,#FF8B20 100%);border-color:#EF7A2D; }
.cover-message { background:linear-gradient(135deg,#075AAB 0%,#129BEA 100%);border-color:#348ECF; }
.cover-file { background:linear-gradient(135deg,#087638 0%,#12A84D 100%);border-color:#299B59; }
.cover-card-art {
  height:112px;display:flex;align-items:center;justify-content:center;
  margin:-2px -4px 6px;border-radius:12px;
  background:linear-gradient(145deg,rgba(255,255,255,.12),rgba(255,255,255,.025));
}
.cover-card-art svg {
  width:100%;height:100%;max-height:118px;overflow:visible;
  filter:drop-shadow(0 7px 7px rgba(0,0,0,.20));
}
.cover-card-eyebrow {
  color:rgba(255,255,255,.88);font-size:9px;font-weight:900;
  letter-spacing:1px;margin-bottom:4px;
}
.cover-card-heading {
  color:#FFFFFF;font-size:20px;font-weight:950;letter-spacing:-.35px;
  line-height:1.12;margin-bottom:5px;text-shadow:0 1px 1px rgba(0,0,0,.10);
}
.cover-card-copy {
  color:rgba(255,255,255,.97);font-size:12px;font-weight:560;line-height:1.4;
}
.cover-card-pill {
  display:inline-flex;align-items:center;justify-content:space-between;gap:14px;
  align-self:flex-start;margin-top:auto;padding:6px 10px;
  border-radius:999px;background:#FFFFFF;color:#183B57;
  font-size:10px;font-weight:900;box-shadow:0 3px 8px rgba(0,0,0,.13);
}
.cover-card-pill span { font-size:16px;line-height:1; }
.gtr-cover-secondary-grid {
  display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;margin-top:11px;
}
.gtr-cover-secondary {
  min-height:143px;padding:11px;border:1px solid transparent;border-radius:15px;
  box-shadow:0 5px 13px rgba(30,50,70,.07);
  transition:transform .16s ease,box-shadow .16s ease;
}
.cover-help { background:linear-gradient(140deg,#FFF0EE,#FADBD9);border-color:#F0CECA; }
.cover-history { background:linear-gradient(140deg,#EDF5FC,#D9EAFB);border-color:#D2E3F4; }
.cover-plans { background:linear-gradient(140deg,#FFF7E8,#FCE8C2);border-color:#F1DDB5; }
.cover-tools { background:linear-gradient(140deg,#F5F0FF,#E7DDFB);border-color:#DFD3F3; }
.cover-small-art {
  height:55px;display:flex;align-items:center;justify-content:flex-end;
  margin-bottom:4px;
}
.cover-small-art svg {
  width:100%;height:100%;max-height:62px;overflow:visible;
  filter:drop-shadow(0 4px 4px rgba(31,44,56,.15));
}
.cover-small-heading { color:#17334F;font-size:14px;font-weight:900;line-height:1.15;margin-bottom:4px; }
.cover-small-copy { color:#354B5C;font-size:10px;line-height:1.35;font-weight:600; }
.cover-help .cover-small-heading { color:#9E2424; }
.cover-plans .cover-small-heading { color:#895411; }
.cover-tools .cover-small-heading { color:#55338C; }
.gtr-cover-footline {
  display:flex;flex-wrap:wrap;justify-content:space-between;gap:7px 12px;
  margin-top:12px;padding:9px 11px;
  border-top:1px solid #DFE7E9;color:#2C6548;
  font-size:10px;font-weight:850;
}
.gtr-login-panel { padding:4px 2px 9px;text-align:center; }
.gtr-login-kicker {
  display:inline-block;padding:5px 9px;border-radius:999px;
  background:#EAF3EF;color:#267348;font-size:9px;font-weight:950;letter-spacing:1px;
}
.gtr-login-title {
  margin:11px 0 5px;color:#16304E;font-size:27px;
  font-weight:950;letter-spacing:-.7px;line-height:1.12;
}
.gtr-login-copy { color:#41566A;font-size:12px;line-height:1.45; }
.gtr-login-method {
  margin:13px auto 0;padding:7px 8px;border:1px solid #DCE5E9;
  border-radius:9px;background:#F7FAFB;color:#31566F;
  font-size:9px;font-weight:900;letter-spacing:.8px;
}
.gtr-login-beta-note {
  margin:5px 0 10px;padding:10px 11px;border-left:3px solid #E88A2E;
  border-radius:0 9px 9px 0;background:#FFF7EA;color:#594B3D;
  font-size:11px;line-height:1.45;
}
.gtr-login-beta-note b { color:#9A4C15; }
.gtr-login-footnote {
  margin:10px 0 1px;color:#627383;font-size:10px;line-height:1.4;text-align:center;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) {
  padding:15px 15px 12px!important;
  border:1px solid #DCE5E9!important;border-radius:20px!important;
  background:linear-gradient(150deg,#FFFFFF 0%,#F8FBFC 100%)!important;
  box-shadow:0 10px 28px rgba(24,48,72,.11)!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stCheckbox"] label {
  color:#263E53!important;font-size:11px!important;font-weight:650!important;line-height:1.4!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) button[kind="primary"] {
  min-height:48px!important;border-radius:999px!important;
  background:linear-gradient(100deg,#123F70,#075A9E)!important;
  border:1px solid #0D477E!important;color:#FFFFFF!important;
  font-size:14px!important;font-weight:900!important;
  box-shadow:0 5px 13px rgba(16,63,112,.22)!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) button[kind="primary"]:disabled {
  opacity:.48!important;box-shadow:none!important;
}
@media(max-width:1100px) {
  .gtr-cover-title { font-size:31px; }
  .gtr-cover-primary { min-height:238px;padding:11px; }
  .cover-card-heading { font-size:17px; }
  .gtr-cover-secondary { min-height:154px;padding:9px; }
}
@media(max-width:850px) {
  .gtr-cover-primary-grid { grid-template-columns:1fr; }
  .gtr-cover-primary { min-height:190px; }
  .gtr-cover-secondary-grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
  .gtr-cover-title { font-size:28px; }
}
@media(max-width:600px) {
  .gtr-cover-hero { padding:17px 16px 15px; }
  .gtr-cover-title { font-size:25px;letter-spacing:-.5px; }
  .gtr-cover-subtitle { font-size:13px; }
  .gtr-cover-secondary-grid { grid-template-columns:1fr 1fr; }
  .gtr-login-title { font-size:24px; }
}


/* Full-width GTR dashboard home: hide the side rail only on Home. */
.gtr-home-page .block-container {max-width:1660px!important;width:100%!important;padding:12px 28px 24px!important;}
.gtr-home-page [data-testid="stHeader"] {background:rgba(255,255,255,.78)!important;}
.gtr-home-topbar {display:grid;grid-template-columns:minmax(330px,1.15fr) minmax(180px,.9fr) minmax(220px,.8fr);gap:16px;align-items:center;padding:8px 4px 12px;margin-bottom:6px;border-bottom:1px solid #E7EAED;}
.gtr-home-ribbon {height:72px;display:flex;align-items:center;overflow:hidden;}
.gtr-home-ribbon svg {width:100%;height:70px;filter:drop-shadow(0 3px 4px rgba(47,73,93,.06));}
.gtr-home-account {display:flex;align-items:center;justify-content:flex-end;gap:10px;color:#17324E;min-width:0;}
.gtr-home-account-avatar {width:38px;height:38px;flex:0 0 38px;border-radius:50%;display:flex;align-items:center;justify-content:center;background:linear-gradient(145deg,#E9F2F8,#D8E6F1);border:1px solid #C8D8E5;color:#234F72;font-size:17px;font-weight:950;}
.gtr-home-account-copy {min-width:0;display:flex;flex-direction:column;gap:2px;}
.gtr-home-account-copy strong {font-size:13px;line-height:1.2;color:#183452;}
.gtr-home-account-copy span {font-size:10px;color:#637486;overflow-wrap:anywhere;}
.gtr-home-hero {position:relative;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:20px;align-items:center;margin:8px 0 17px;padding:8px 4px 10px;}
.gtr-home-headline {color:#112C4F;font-size:clamp(31px,3.2vw,48px);font-weight:950;letter-spacing:-1.6px;line-height:1.08;margin:0 0 8px;}
.gtr-home-headline .saffron {color:#E65F18;}
.gtr-home-headline .green {color:#138044;}
.gtr-home-subtitle {color:#263F5A;font-size:17px;font-weight:600;line-height:1.45;}
.gtr-home-trust {white-space:nowrap;display:inline-flex;align-items:center;gap:9px;padding:11px 15px;border-radius:999px;border:1.5px solid #299B64;background:linear-gradient(90deg,#FFFFFF,#F4FAF6);color:#142F4B;font-size:14px;font-weight:900;box-shadow:0 4px 12px rgba(27,93,66,.06);}
.gtr-home-trust .dot-saffron {color:#E7832A;}
.gtr-home-trust .dot-green {color:#27924D;}
.gtr-home-primary-card {position:relative;isolation:isolate;overflow:hidden;display:flex;flex-direction:column;justify-content:center;height:302px;padding:20px 18px 62px;border-radius:20px;border:1px solid rgba(31,55,77,.12);box-shadow:0 9px 22px rgba(27,46,65,.13);}
.gtr-home-primary-card .card-art {position:absolute;z-index:-1;right:0;top:0;width:66%;height:100%;object-fit:cover;object-position:center;filter:saturate(1.04) contrast(1.02);}
.gtr-home-primary-card:after {content:"";position:absolute;z-index:-1;inset:0;background:linear-gradient(90deg,rgba(0,0,0,.10) 0%,rgba(0,0,0,.02) 48%,transparent 75%);pointer-events:none;}
.gtr-home-primary-card.link {background:linear-gradient(115deg,#F05A13,#FF9A22);}
.gtr-home-primary-card.message {background:linear-gradient(115deg,#075EAE,#1499E8);}
.gtr-home-primary-card.file {background:linear-gradient(115deg,#08753C,#10A64C);}
/* Scam News: a confident alert palette that matches the red siren artwork,
   while keeping the headline legible and visually distinct from the other tools. */
.gtr-home-primary-card.news {
  background:linear-gradient(118deg,#7F1D35 0%,#A92338 48%,#D84B3D 100%);
  border:1px solid rgba(255,255,255,.28);
  box-shadow:0 12px 28px rgba(91,24,39,.20);
}
.gtr-home-primary-card.news:after {
  background:linear-gradient(90deg,rgba(49,10,25,.22) 0%,rgba(71,14,28,.12) 42%,rgba(255,255,255,.02) 76%,transparent 100%);
}
.gtr-home-primary-card.news .card-art {
  right:0;top:4%;width:64%;height:92%;
  object-fit:contain;object-position:center right;
  mix-blend-mode:multiply;
  filter:drop-shadow(0 9px 14px rgba(52,11,24,.22));
}
.gtr-home-primary-card.news .gtr-home-card-title,
.gtr-home-primary-card.news .gtr-home-card-description,
.gtr-home-primary-card.news .gtr-home-card-icon {
  color:#FFFFFF;
}
.gtr-home-card-content {position:relative;z-index:2;width:57%;max-width:255px;}
.gtr-home-card-icon {font-size:27px;line-height:1;margin-bottom:10px;color:#FFFFFF;text-shadow:0 2px 4px rgba(0,0,0,.13);}
.gtr-home-card-title {color:#FFFFFF;font-size:clamp(22px,2vw,29px);font-weight:950;line-height:1.06;letter-spacing:-.6px;margin-bottom:10px;text-shadow:0 2px 4px rgba(0,0,0,.16);}
.gtr-home-card-description {color:rgba(255,255,255,.98);font-size:14px;line-height:1.42;font-weight:650;max-width:215px;text-shadow:0 1px 3px rgba(0,0,0,.15);}
.gtr-home-secondary-card {position:relative;isolation:isolate;overflow:hidden;min-height:176px;height:176px;padding:17px 13px 52px;border-radius:19px;border:1px solid rgba(31,55,77,.09);box-shadow:0 7px 17px rgba(30,50,70,.09);}
.gtr-home-secondary-card .small-art {position:absolute;z-index:-1;right:3px;top:4px;width:48%;height:92%;object-fit:contain;object-position:center right;filter:drop-shadow(0 7px 7px rgba(34,49,64,.12));}
.gtr-home-secondary-card.help {background:linear-gradient(120deg,#FFF1EF,#F9D9D8);}
.gtr-home-secondary-card.history {background:linear-gradient(120deg,#EDF6FD,#DCECFB);}
.gtr-home-secondary-card.plans {background:linear-gradient(120deg,#FFF7E8,#FCE9C5);}
.gtr-home-secondary-card.tools {background:linear-gradient(120deg,#F6F0FF,#E9DEFC);}
.gtr-home-small-content {position:relative;z-index:2;width:64%;max-width:205px;}
.gtr-home-small-title {font-size:18px;font-weight:950;line-height:1.1;letter-spacing:-.3px;color:#18324D;margin:3px 0 6px;}
.gtr-home-small-copy {color:#263F54;font-size:12px;line-height:1.35;font-weight:650;}
.gtr-home-secondary-card.help .gtr-home-small-title {color:#A31F24;}
.gtr-home-secondary-card.history .gtr-home-small-title {color:#174F86;}
.gtr-home-secondary-card.plans .gtr-home-small-title {color:#80500D;}
.gtr-home-secondary-card.tools .gtr-home-small-title {color:#4D2A88;}
.gtr-home-benefits {display:flex;align-items:center;justify-content:space-around;gap:15px;margin:15px 0 0;padding:13px 10px;border-top:1px solid #E5EBE9;border-bottom:1px solid #E5EBE9;background:linear-gradient(90deg,#F0FAF5 0%,#FFFFFF 35%,#FFF9F0 100%);}
.gtr-home-benefit {display:flex;align-items:center;gap:10px;min-width:0;color:#183C53;font-size:13px;font-weight:850;line-height:1.2;}
.gtr-home-benefit .benefit-icon {font-size:26px;color:#168246;}
.gtr-home-bottom-ribbon {height:13px;margin-top:10px;border-radius:999px;background:linear-gradient(175deg,transparent 0 26%,#EA8A2E 27% 42%,#FFF 43% 58%,#23824B 59% 74%,transparent 75% 100%);opacity:.9;}
/* Real Streamlit buttons sit visually within the illustrated cards. */
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-home-primary-card),
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-home-secondary-card) {padding:0!important;border:0!important;border-radius:20px!important;background:transparent!important;box-shadow:none!important;overflow:visible!important;}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-home-primary-card) [data-testid="stButton"],
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-home-secondary-card) [data-testid="stButton"] {position:relative;z-index:4;margin-top:-58px!important;margin-left:17px!important;margin-bottom:8px!important;width:max-content!important;}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-home-primary-card) [data-testid="stButton"] > button,
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-home-secondary-card) [data-testid="stButton"] > button {width:auto!important;min-width:135px!important;min-height:38px!important;padding:7px 18px!important;border:1px solid rgba(255,255,255,.9)!important;border-radius:999px!important;background:#FFFFFF!important;color:#15344F!important;font-weight:900!important;font-size:13px!important;box-shadow:0 4px 11px rgba(17,41,63,.18)!important;}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-home-secondary-card) [data-testid="stButton"] {margin-top:-48px!important;margin-left:10px!important;margin-bottom:7px!important;}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-home-secondary-card) [data-testid="stButton"] > button {min-width:112px!important;min-height:32px!important;padding:5px 13px!important;font-size:11px!important;}
@media(max-width:1100px) {.gtr-home-primary-card{height:275px;padding:16px 13px 57px}.gtr-home-card-content{width:60%}.gtr-home-card-title{font-size:22px}.gtr-home-card-description{font-size:12px}.gtr-home-secondary-card{height:190px;min-height:190px;padding:13px 10px 48px}.gtr-home-small-title{font-size:16px}}
@media(max-width:820px) {.gtr-home-hero{grid-template-columns:1fr;gap:10px}.gtr-home-primary-grid{grid-template-columns:1fr}.gtr-home-primary-card{height:250px}.gtr-home-secondary-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.gtr-home-benefits{flex-wrap:wrap;justify-content:flex-start}}
@media(max-width:520px) {.gtr-home-page .block-container{padding-left:10px!important;padding-right:10px!important}.gtr-home-headline{font-size:29px}.gtr-home-subtitle{font-size:14px}.gtr-home-primary-card{height:235px}.gtr-home-secondary-grid{grid-template-columns:1fr 1fr;gap:8px}.gtr-home-secondary-card{height:178px;min-height:178px}.gtr-home-small-title{font-size:14px}.gtr-home-small-copy{font-size:10px}}


/* Final polish for the signed-in GTR Home dashboard. */
div[data-testid="stMainBlockContainer"], .main .block-container {
  box-sizing:border-box!important;
  max-width:1760px!important;
  width:100%!important;
  min-width:0!important;
  margin-left:auto!important;margin-right:auto!important;
  padding-left:18px!important;padding-right:18px!important;
}
.gtr-home-ribbon {height:76px;display:flex;align-items:center;overflow:hidden;}
.gtr-home-ribbon svg {width:100%;height:76px;filter:drop-shadow(0 5px 7px rgba(40,60,80,.08));}
.gtr-home-account {gap:12px;}
.gtr-home-account-avatar {width:42px;height:42px;flex-basis:42px;font-size:18px;box-shadow:0 3px 10px rgba(25,55,80,.10);}
.gtr-home-account-copy strong {font-size:15px;}
.gtr-home-account-copy span {font-size:11px;}
.gtr-home-hero {margin:12px 0 20px;padding:8px 2px 12px;gap:24px;}
.gtr-home-headline {font-size:clamp(34px,3.6vw,54px);letter-spacing:-1.8px;line-height:1.08;}
.gtr-home-subtitle {font-size:18px;max-width:980px;}
.gtr-home-trust {padding:12px 17px;font-size:15px;gap:10px;box-shadow:0 5px 15px rgba(27,93,66,.09);}
.gtr-home-primary-card {height:320px;min-height:320px;padding:20px 18px 58px;border-radius:22px;border:1px solid rgba(255,255,255,.7);box-shadow:0 12px 28px rgba(21,47,74,.13);transition:transform .18s ease,box-shadow .18s ease;}
.gtr-home-primary-card:hover {transform:translateY(-3px);box-shadow:0 17px 34px rgba(21,47,74,.18);}
.gtr-home-primary-card .card-art {right:0;top:3%;width:66%;height:94%;object-fit:contain;object-position:center right;filter:drop-shadow(0 7px 10px rgba(12,31,54,.15));}
.gtr-home-primary-card:after {background:linear-gradient(90deg,rgba(0,0,0,.12) 0%,rgba(0,0,0,.045) 39%,transparent 73%);}
.gtr-home-card-content {width:54%;max-width:275px;}
.gtr-home-card-icon {font-size:30px;margin-bottom:12px;}
.gtr-home-card-title {font-size:clamp(24px,2.15vw,31px);margin-bottom:10px;}
.gtr-home-card-description {font-size:15px;line-height:1.45;max-width:230px;}
.gtr-home-secondary-grid {gap:15px;margin-top:18px;}
.gtr-home-secondary-card {min-height:190px;height:190px;padding:17px 14px 54px;border-radius:20px;border:1px solid rgba(255,255,255,.8);box-shadow:0 8px 20px rgba(21,47,74,.09);transition:transform .18s ease,box-shadow .18s ease;}
.gtr-home-secondary-card:hover {transform:translateY(-3px);box-shadow:0 14px 26px rgba(21,47,74,.13);}
.gtr-home-secondary-card .small-art {top:3px;right:1px;width:53%;height:92%;object-fit:contain;object-position:center right;filter:drop-shadow(0 6px 9px rgba(30,45,60,.14));}
.gtr-home-small-content {width:62%;max-width:215px;}
.gtr-home-small-title {font-size:19px;line-height:1.12;margin-bottom:7px;}
.gtr-home-small-copy {font-size:13px;line-height:1.4;}
.gtr-home-benefits {margin-top:20px;padding:15px 16px;border-radius:16px;border:1px solid #E7ECE8;box-shadow:0 4px 13px rgba(32,57,76,.045);}
.gtr-home-benefit {font-size:14px;gap:11px;}
.gtr-home-benefit .benefit-icon {font-size:28px;}
.gtr-home-bottom-ribbon {height:16px;margin-top:13px;}
/* Smooth, consistent, high-contrast buttons for the Home dashboard. */
div[data-testid="stMainBlockContainer"] button[kind="secondary"],
.main .block-container button[kind="secondary"] {
  min-height:44px!important;padding:9px 22px!important;border-radius:999px!important;
  border:1px solid #C9D7E0!important;background:linear-gradient(180deg,#FFFFFF 0%,#F5F8FA 100%)!important;
  color:#173B59!important;font-size:14px!important;font-weight:850!important;letter-spacing:.05px!important;
  box-shadow:0 4px 12px rgba(18,48,75,.12)!important;
  transition:transform .16s ease,box-shadow .16s ease,background .16s ease!important;
}
div[data-testid="stMainBlockContainer"] button[kind="secondary"]:hover,
.main .block-container button[kind="secondary"]:hover {
  transform:translateY(-2px)!important;background:#FFFFFF!important;border-color:#8DAFC3!important;
  box-shadow:0 8px 18px rgba(18,48,75,.18)!important;
}
div[data-testid="stMainBlockContainer"] [data-testid="stButton"] {margin-top:8px!important;}
div[data-testid="stMainBlockContainer"] [data-testid="stButton"] button {white-space:nowrap!important;}
div[data-testid="stMainBlockContainer"] button[kind="secondary"]:focus-visible {outline:3px solid rgba(30,120,170,.35)!important;outline-offset:3px!important;}
@media(max-width:1100px) {
  div[data-testid="stMainBlockContainer"],.main .block-container {width:100%!important;max-width:100%!important;box-sizing:border-box!important;padding-left:12px!important;padding-right:12px!important;}
  .gtr-home-primary-card {height:292px;min-height:292px;}
  .gtr-home-secondary-card {height:188px;min-height:188px;}
  .gtr-home-card-title {font-size:23px;}
  .gtr-home-card-description {font-size:13px;}
  .gtr-home-small-title {font-size:17px;}
}
@media(max-width:820px) {
  div[data-testid="stMainBlockContainer"],.main .block-container {width:100%!important;max-width:100%!important;box-sizing:border-box!important;padding-left:8px!important;padding-right:8px!important;}
  .gtr-home-hero {grid-template-columns:1fr;gap:12px;}
  .gtr-home-primary-grid {grid-template-columns:1fr;}
  .gtr-home-primary-card {height:260px;min-height:260px;}
  .gtr-home-secondary-grid {grid-template-columns:repeat(2,minmax(0,1fr));}
  .gtr-home-benefits {flex-wrap:wrap;justify-content:flex-start;}
}
@media(max-width:520px) {
  .gtr-home-headline {font-size:29px;letter-spacing:-.6px;}
  .gtr-home-subtitle {font-size:14px;}
  .gtr-home-primary-card {height:238px;min-height:238px;}
  .gtr-home-secondary-card {height:180px;min-height:180px;}
  .gtr-home-secondary-grid {gap:8px;}
  .gtr-home-small-title {font-size:14px;}
  .gtr-home-small-copy {font-size:10px;}
}


/* First-visit cover refresh: richer visual hierarchy and a clean privacy control. */
.gtr-cover-hero {
  display:grid!important;
  grid-template-columns:112px minmax(0,1fr) 112px;
  align-items:center!important;
  gap:17px!important;
  min-height:236px;
  padding:24px 22px!important;
  border:1px solid #174B70!important;
  border-left:5px solid #F2A12D!important;
  border-radius:21px!important;
  background:
    radial-gradient(circle at 94% 36%,rgba(0,184,224,.24),transparent 28%),
    radial-gradient(circle at 4% 100%,rgba(238,132,34,.24),transparent 26%),
    linear-gradient(112deg,#061D39 0%,#0B3158 58%,#073C56 100%)!important;
  box-shadow:0 13px 30px rgba(10,39,65,.18)!important;
}
.gtr-cover-hero:after {
  right:110px!important;top:-100px!important;width:250px!important;height:250px!important;
  border-color:rgba(73,211,236,.12)!important;
  box-shadow:0 0 0 18px rgba(73,211,236,.035),0 0 0 38px rgba(73,211,236,.025)!important;
}
.gtr-cover-emblem {
  position:relative;z-index:1;display:flex;align-items:center;justify-content:center;
  min-width:0;min-height:150px;border-right:1px solid rgba(174,220,242,.35);
  padding-right:14px;
}
.gtr-cover-emblem svg {
  width:100%;max-width:108px;height:auto;
  filter:drop-shadow(0 8px 13px rgba(0,0,0,.30));
}
.gtr-cover-hero-copy {position:relative;z-index:1;min-width:0;}
.gtr-cover-kicker {
  background:rgba(255,255,255,.10)!important;
  border:1px solid rgba(255,255,255,.18);
  color:#FFD98F!important;font-size:10px!important;
}
.gtr-cover-title {
  color:#FFFFFF!important;font-size:clamp(25px,2.55vw,37px)!important;
  line-height:1.12!important;letter-spacing:-.8px!important;
}
.cover-saffron {color:#FFC05A!important;}
.cover-green {color:#7EE3A8!important;}
.gtr-cover-subtitle {
  color:#E8F2FA!important;font-size:14px!important;line-height:1.48!important;
  font-weight:550!important;
}
.gtr-cover-trust {gap:7px!important;margin-top:13px!important;}
.gtr-cover-trust span {
  padding:6px 9px!important;
  background:rgba(255,255,255,.10)!important;
  border:1px solid rgba(222,240,250,.24)!important;
  color:#FFFFFF!important;font-size:10px!important;
  box-shadow:none!important;
}
.gtr-cover-globe {
  position:relative;z-index:1;display:flex;align-items:center;justify-content:center;
  min-width:0;opacity:.96;filter:drop-shadow(0 0 15px rgba(0,187,235,.22));
}
.gtr-cover-globe svg {display:block;width:100%;max-width:116px;height:auto;}
.gtr-login-panel {padding:7px 4px 14px!important;}
.gtr-login-kicker {font-size:10px!important;padding:6px 11px!important;}
.gtr-login-title {
  margin:12px 0 7px!important;font-size:29px!important;
  line-height:1.16!important;letter-spacing:-.6px!important;
}
.gtr-login-copy {font-size:13px!important;line-height:1.5!important;}
.gtr-login-method {
  margin-top:14px!important;padding:9px 10px!important;
  font-size:10px!important;letter-spacing:.65px!important;
}
.gtr-login-section-label {
  margin:8px 0 7px;color:#A25A18;font-size:10px;
  font-weight:950;letter-spacing:1.35px;line-height:1.3;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) {
  min-width:0!important;
  padding:18px 17px 15px!important;
  border:1px solid #D6E1E9!important;
  border-radius:21px!important;
  background:linear-gradient(155deg,#FFFFFF 0%,#F5F9FC 100%)!important;
  box-shadow:0 12px 30px rgba(20,49,75,.12)!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] {
  display:block!important;width:100%!important;min-width:0!important;
  margin:7px 0 11px!important;overflow:hidden!important;
  border:1px solid #D3E1EB!important;border-radius:13px!important;
  background:#F7FAFC!important;box-shadow:none!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] details {
  width:100%!important;min-width:0!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] summary {
  display:flex!important;align-items:center!important;justify-content:space-between!important;
  gap:12px!important;width:100%!important;min-width:0!important;
  min-height:54px!important;padding:13px 15px!important;box-sizing:border-box!important;
  background:linear-gradient(100deg,#EDF4F9,#F8FBFD)!important;
  color:#234F72!important;font-size:13px!important;font-weight:850!important;
  line-height:1.35!important;white-space:normal!important;overflow:visible!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] summary > span,
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] summary [data-testid="stMarkdownContainer"] {
  flex:1 1 auto!important;min-width:0!important;
  white-space:normal!important;overflow-wrap:anywhere!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] summary p {
  margin:0!important;color:#234F72!important;font-size:13px!important;
  font-weight:850!important;line-height:1.35!important;white-space:normal!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] summary svg {
  flex:0 0 20px!important;width:20px!important;height:20px!important;
  margin-left:auto!important;color:#315E7B!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] [data-testid="stMarkdownContainer"] {
  padding:4px 13px 12px!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stExpander"] li {
  font-size:12px!important;line-height:1.45!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stCheckbox"] {
  margin:8px 0 10px!important;padding:12px 13px!important;
  border:1px solid #E6D8BE!important;border-radius:12px!important;
  background:#FFF8EC!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stCheckbox"] label,
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stCheckbox"] label p {
  color:#354C5D!important;font-size:12px!important;line-height:1.45!important;
  font-weight:650!important;white-space:normal!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) button[kind="primary"] {
  min-height:51px!important;white-space:normal!important;
  padding:11px 15px!important;line-height:1.3!important;
}
@media(max-width:1100px) {
  .gtr-cover-hero {grid-template-columns:88px minmax(0,1fr)!important;gap:13px!important;padding:20px 17px!important;}
  .gtr-cover-emblem {min-height:125px;padding-right:10px;}
  .gtr-cover-emblem svg {max-width:82px;}
  .gtr-cover-globe {display:none!important;}
  .gtr-cover-title {font-size:clamp(24px,3vw,32px)!important;}
}
@media(max-width:850px) {
  .gtr-cover-hero {grid-template-columns:1fr!important;min-height:0!important;}
  .gtr-cover-emblem {display:none!important;}
  .gtr-cover-title {font-size:29px!important;}
  .gtr-login-title {font-size:25px!important;}
}
@media(max-width:600px) {
  .gtr-cover-hero {padding:17px 16px!important;}
  .gtr-cover-title {font-size:25px!important;}
  .gtr-login-title {font-size:23px!important;}
}

/* Privacy disclosure uses a dedicated button instead of Streamlit's narrow expander summary. */
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stButton"] button[kind="secondary"] {
  display:flex!important;align-items:center!important;justify-content:center!important;
  width:100%!important;min-height:50px!important;height:auto!important;
  padding:12px 14px!important;white-space:normal!important;
  overflow-wrap:anywhere!important;text-align:center!important;
  border:1px solid #C8D9E6!important;border-radius:12px!important;
  background:linear-gradient(100deg,#EFF5FA,#FFFFFF)!important;
  color:#234F72!important;font-size:13px!important;font-weight:850!important;
  line-height:1.35!important;box-shadow:0 3px 9px rgba(32,68,94,.07)!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stButton"] button[kind="secondary"]:hover {
  border-color:#8EADC2!important;background:#E8F1F8!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stVerticalBlockBorderWrapper"] {
  margin:8px 0 10px!important;padding:12px 13px!important;
  border:1px solid #D6E2EA!important;border-radius:12px!important;
  background:#F8FBFD!important;box-shadow:none!important;
}
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stCheckbox"] label,
div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-login-panel) [data-testid="stCheckbox"] label p {
  white-space:normal!important;overflow-wrap:anywhere!important;
}
</style>
""", unsafe_allow_html=True)

def render_gtr_cover(authenticated=False):
    """Render the same polished GTR cover for sign-in and first-use acknowledgement."""
    show_brand_lockup(size=78)
    show_india_masthead(compact=True)

    cover_left, cover_right = st.columns([2.75, 1.35], gap="large")

    with cover_left:
        st.markdown(
            '<div class="gtr-cover-hero">'
            '<div class="gtr-cover-emblem" aria-hidden="true">'
            '<svg viewBox="0 0 150 170" xmlns="http://www.w3.org/2000/svg">'
            '<defs><linearGradient id="cover-shield-edge" x1="0" y1="0" x2="1" y2="1">'
            '<stop stop-color="#FFE6A8"/><stop offset=".52" stop-color="#F6A12A"/><stop offset="1" stop-color="#48D9B0"/>'
            '</linearGradient><linearGradient id="cover-shield-core" x1="0" y1="0" x2="1" y2="1">'
            '<stop stop-color="#174D7B"/><stop offset="1" stop-color="#061B36"/></linearGradient></defs>'
            '<circle cx="75" cy="82" r="70" fill="none" stroke="#23C8EF" stroke-opacity=".25" stroke-width="2"/>'
            '<path d="M75 9 132 31v49c0 39-23 63-57 80C41 143 18 119 18 80V31z" fill="#03172B" stroke="url(#cover-shield-edge)" stroke-width="6"/>'
            '<path d="M75 19 122 38v42c0 32-18 53-47 68-29-15-47-36-47-68V38z" fill="url(#cover-shield-core)" stroke="#A4DDF2" stroke-opacity=".65" stroke-width="1.5"/>'
            '<path d="M48 56q27-26 54 0M56 67q19-18 38 0" fill="none" stroke="#FFC64C" stroke-width="6" stroke-linecap="round"/>'
            '<text x="75" y="103" text-anchor="middle" font-family="Arial,sans-serif" font-size="31" font-weight="900" fill="#FFFFFF">GTR</text>'
            '<circle cx="75" cy="124" r="13" fill="#087B9C" stroke="#54E6EA" stroke-width="2"/>'
            '<path d="m68 124 5 5 10-12" fill="none" stroke="#8BFF9A" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>'
            '</svg></div>'
            '<div class="gtr-cover-hero-copy">'
            '<div class="gtr-cover-kicker">YOUR ONLINE-SAFETY COMPANION · PUBLIC BETA</div>'
            '<div class="gtr-cover-title">Stay Safe Online. '
            '<span class="cover-saffron">Spot Scams.</span> '
            '<span class="cover-green">Stop Fraud.</span></div>'
            '<div class="gtr-cover-subtitle">Check suspicious links, messages and files. '
            'Understand the warning signs, see what the evidence says and know what to do next.</div>'
            '<div class="gtr-cover-trust"><span>✓ Clear explanations</span>'
            '<span>✓ Practical next steps</span><span>✓ Made for everyday users</span></div>'
            '</div>'
            '<div class="gtr-cover-globe" aria-hidden="true">'
            '<svg viewBox="0 0 170 170" xmlns="http://www.w3.org/2000/svg">'
            '<circle cx="85" cy="85" r="71" fill="#0B5A88" fill-opacity=".22" stroke="#35D4F5" stroke-width="2"/>'
            '<ellipse cx="85" cy="85" rx="33" ry="71" fill="none" stroke="#35D4F5" stroke-opacity=".75" stroke-width="1.5"/>'
            '<ellipse cx="85" cy="85" rx="56" ry="71" fill="none" stroke="#35D4F5" stroke-opacity=".4" stroke-width="1"/>'
            '<ellipse cx="85" cy="85" rx="70" ry="25" fill="none" stroke="#35D4F5" stroke-opacity=".65" stroke-width="1.5"/>'
            '<ellipse cx="85" cy="85" rx="70" ry="48" fill="none" stroke="#35D4F5" stroke-opacity=".35" stroke-width="1"/>'
            '<path d="m45 53 18-15 19 6 7 17-17 10-19-5zM94 34l17 9-3 17-14 8-9-15zM107 90l23-9 15 14-12 17-22-4-10-10zM42 102l20-11 18 11-5 20-23 9-13-15z" fill="#56DDEA" fill-opacity=".28" stroke="#78F1F7" stroke-opacity=".65"/>'
            '<g fill="#A3FAFF"><circle cx="63" cy="57" r="3"/><circle cx="103" cy="58" r="3"/><circle cx="126" cy="99" r="3"/><circle cx="60" cy="117" r="3"/><circle cx="88" cy="84" r="3"/></g>'
            '</svg></div></div>',
            unsafe_allow_html=True,
        )

        primary_cards = [
            ("link", "cover-link", "Check a Link",
             "Review an unfamiliar website before you open it.", "CHECK A WEBSITE"),
            ("message", "cover-message", "Check a Message",
             "Look for pressure, payment requests and suspicious links.", "SMS · WHATSAPP · EMAIL"),
            ("file", "cover-file", "Check a File",
             "Look up known file-threat reports without running the file.", "DOCUMENTS · ATTACHMENTS"),
        ]
        primary_html = []
        for art_key, style, heading, description, eyebrow in primary_cards:
            primary_html.append(
                f'<div class="gtr-cover-primary {style}">'
                f'<div class="cover-card-art">{dashboard_illustration(art_key)}</div>'
                f'<div class="cover-card-eyebrow">{eyebrow}</div>'
                f'<div class="cover-card-heading">{heading}</div>'
                f'<div class="cover-card-copy">{description}</div>'
                '<div class="cover-card-pill">Available after sign-in <span>→</span></div>'
                '</div>'
            )

        secondary_cards = [
            ("help", "cover-help", "Report Fraud & Get Help",
             "Official complaint portals and helplines."),
            ("history", "cover-history", "My Checks",
             "Review your recent safety checks."),
            ("plans", "cover-plans", "Plans & Billing",
             "View account and support options."),
            ("tools", "cover-tools", "More Tools",
             "Explore additional safety resources."),
        ]
        secondary_html = []
        for art_key, style, heading, description in secondary_cards:
            secondary_html.append(
                f'<div class="gtr-cover-secondary {style}">'
                f'<div class="cover-small-art">{dashboard_illustration(art_key)}</div>'
                f'<div class="cover-small-heading">{heading}</div>'
                f'<div class="cover-small-copy">{description}</div>'
                '</div>'
            )

        st.markdown(
            '<div class="gtr-cover-primary-grid">' + "".join(primary_html) + '</div>'
            '<div class="gtr-cover-secondary-grid">' + "".join(secondary_html) + '</div>'
            '<div class="gtr-cover-footline">'
            '<span>✓ Checks available threat reports</span>'
            '<span>✦ Plain-language guidance</span>'
            '<span>✓ Built for everyday online safety</span>'
            '</div>',
            unsafe_allow_html=True,
        )

    with cover_right:
        with st.container(border=True):
            if authenticated:
                st.markdown(
                    '<div class="gtr-login-panel">'
                    '<div class="gtr-login-kicker">ACCOUNT VERIFIED</div>'
                    '<div class="gtr-login-title">One final step</div>'
                    '<div class="gtr-login-copy">Review the privacy and safe-use notice before starting your checks.</div>'
                    '<div class="gtr-login-method">PUBLIC BETA · YOUR FIRST VISIT</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    '<div class="gtr-login-panel">'
                    '<div class="gtr-login-kicker">WELCOME</div>'
                    '<div class="gtr-login-title">Welcome to GTR</div>'
                    '<div class="gtr-login-copy">Sign in to check, report and understand online threats.</div>'
                    '<div class="gtr-login-method">GOOGLE ACCOUNT · VERIFIED EMAIL</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )

            st.markdown(
                '<div class="gtr-login-beta-note"><b>Public beta notice</b><br>'
                'GTR is a careful first check, not a guarantee. Results may be incomplete or wrong; '
                'no warning does not prove that something is safe.</div>',
                unsafe_allow_html=True,
            )

            st.markdown(
                '<div class="gtr-login-section-label">BEFORE YOU CONTINUE</div>',
                unsafe_allow_html=True,
            )
            if "gtr_cover_privacy_open" not in st.session_state:
                st.session_state.gtr_cover_privacy_open = False

            privacy_open = bool(st.session_state.gtr_cover_privacy_open)
            privacy_label = (
                "Hide privacy & safe-use details  −"
                if privacy_open else
                "Read privacy & safe-use details  +"
            )
            if st.button(
                privacy_label,
                type="secondary",
                use_container_width=True,
                key="gtr_cover_privacy_toggle",
            ):
                st.session_state.gtr_cover_privacy_open = not privacy_open
                st.rerun()

            if st.session_state.gtr_cover_privacy_open:
                with st.container(border=True):
                    st.markdown("**How GTR uses information**")
                    st.markdown(
                        "- **Google sign-in:** GTR receives your Google account name, verified email and account identifier. "
                        "Your email, India date and daily-allowance status are stored to operate the service.\n"
                        "- **Links and IP addresses:** these may be sent to the security-information providers needed for a check.\n"
                        "- **Pasted messages:** checked by GTR's warning-sign tool and not forwarded to threat-intelligence providers.\n"
                        "- **Files:** temporarily processed by the app server to calculate hashes. File contents are not sent to hash-check providers or executed.\n"
                        "- **Optional website behaviour scans:** send the link separately to urlscan.io. An unlisted report can be viewed by anyone who has its report link.\n"
                        "- **Session information:** check history and watchlists are held for the current session. Providers and hosting services have their own privacy and retention practices."
                    )
                    st.warning(
                        "Never enter passwords, OTPs, UPI PINs, bank details, private reset links or confidential files."
                    )

            if authenticated:
                accepted = st.checkbox(
                    "I have read the notice. I will use GTR responsibly and check only information I am authorised to use.",
                    key="gtr_beta_notice_checkbox",
                )
                if st.button(
                    "Accept & Continue to GTR",
                    type="primary",
                    use_container_width=True,
                    disabled=not accepted,
                    key="gtr_beta_notice_continue",
                ):
                    st.session_state.gtr_beta_notice_accepted = True
                    st.rerun()
                st.markdown(
                    '<div class="gtr-login-footnote">One-time acknowledgement before you open the GTR tools.</div>',
                    unsafe_allow_html=True,
                )
            else:
                if st.button(
                    "Continue with Google",
                    type="primary",
                    use_container_width=True,
                    key="gtr_login_cover_button",
                ):
                    st.login()
                st.markdown(
                    '<div class="gtr-login-footnote">No separate GTR password to create or remember. '
                    'New users can start with their Google account.</div>',
                    unsafe_allow_html=True,
                )

    st.divider()
    st.markdown("### Free first checks and transparent pricing")
    st.markdown(
        "**Free trial:** one successful first check for each tool per verified Google account "
        "(Link, Message, File, Advanced IOC and Personal Data Leak Check). "
        "Failed or incomplete checks do not use the trial. Scam News remains free to browse."
    )
    public_price_cols = st.columns(2, gap="medium")
    with public_price_cols[0]:
        with st.container(border=True):
            st.markdown("#### GTR Personal")
            st.markdown("## ₹150 / month")
            st.caption("For individual users.")
    with public_price_cols[1]:
        with st.container(border=True):
            st.markdown("#### GTR Business")
            st.markdown("## ₹1,500 / month")
            st.caption("For business accounts.")
    st.caption(
        "Monthly subscriptions are currently optional support plans. They do not reset "
        "one-time free investigation allowances or add extra scans. Google sign-in is required "
        "to run checks; visitors can view this page and the prices without signing in."
    )
    st.caption(
        "After the complimentary Personal Data Leak Check report, additional reports are "
        "₹59 for one or ₹149 for three."
    )

    st.caption(
        "GTR is an independent Indian online-safety project. It is not a government service, "
        "does not guarantee detection of every scam and should not replace advice from your bank or the authorities."
    )


# --- Mandatory Google sign-in gate ---
google_auth_settings = st.secrets.get("auth", {})
if not google_auth_configured(google_auth_settings):
    show_brand_lockup(size=84)
    st.markdown(
        '<div class="hero-wrap"><div class="hero-kicker">GTR / SECURE ACCESS</div>'
        '<div class="hero-title">Google sign-in is being configured.</div>'
        '<div class="hero-copy">GTR is locked until its owner finishes Google authentication setup. '
        'No investigation tools are available without a verified Google account.</div></div>',
        unsafe_allow_html=True
    )
    st.warning(
        "Owner setup required: add the Google OAuth client ID, client secret, redirect URI "
        "and a strong cookie secret in Streamlit app Secrets under [auth]."
    )
    st.stop()

if not st.user.is_logged_in:
    render_gtr_cover(authenticated=False)
    st.stop()

google_user = st.user
google_identity_ok, google_email = verified_google_identity(google_user)
if not google_identity_ok:
    st.error(
        "Google did not provide a verified email identity for this session. "
        "Access is denied. Sign out and try a Google account with a verified email."
    )
    st.button("Sign out", on_click=st.logout)
    st.stop()

# --- Application-level owner and approved-user access control ---
gtr_access_settings = st.secrets.get("gtr_access", {})
if not access_control_configured(gtr_access_settings):
    show_brand_lockup(size=84)
    st.markdown(
        '<div class="hero-wrap"><div class="hero-kicker">GTR / OWNER SETUP</div>'
        '<div class="hero-title">Access control needs to be configured.</div>'
        '<div class="hero-copy">Google sign-in is active, but GTR remains locked until its owner '
        'email and approved-user list are configured in Streamlit Secrets.</div></div>',
        unsafe_allow_html=True
    )
    st.code(
        '[gtr_access]\n'
        'owner_email = "your-owner-google-email@example.com"\n'
        'allowed_emails = []',
        language="toml"
    )
    st.stop()

access_role = access_role_for_email(google_email, gtr_access_settings)
owner_unlimited = access_role == "owner"
subscription_info = None
subscription_lookup_error = None
subscription_plan = None

if not owner_unlimited:
    try:
        subscription_info = get_user_subscription_status(st.secrets, google_email)
    except PaymentGatewayError as exc:
        subscription_lookup_error = str(exc)

if access_role is None and subscription_info and subscription_info.get("active"):
    access_role = "user"
    subscription_plan = subscription_info.get("plan_key")

if access_role is None:
    render_subscription_portal(
        google_email,
        st.secrets,
        subscription_info=subscription_info,
        locked=True,
        lookup_error=subscription_lookup_error,
    )
    st.button("Sign out", on_click=st.logout, use_container_width=True)
    st.stop()

if not subscription_plan and subscription_info and subscription_info.get("active"):
    subscription_plan = subscription_info.get("plan_key")

# --- Shared daily quota: one complete report per user per India calendar day ---
daily_limit_settings = st.secrets.get("rate_limit", {})
alert_settings = st.secrets.get("alerts", {})
if (
    not owner_unlimited
    and gtr_access_settings.get("public_registration") is True
):
    @st.cache_data(ttl=60, show_spinner=False)
    def _public_beta_guardrails_ready():
        return public_beta_limits_ready(daily_limit_settings)

    if not _public_beta_guardrails_ready():
        st.warning(
            "GTR is open for browsing, but investigations are temporarily unavailable. "
            "The Supabase public-beta attempt-limit and per-tool entitlement migrations "
            "must be verified before any free check can start. No provider requests will "
            "be sent unless the server can reserve and record the one-time allowance."
        )

if not rate_limit_configured(daily_limit_settings) and not owner_unlimited:
    st.warning(
        "GTR is available to browse, but checks are disabled until the owner configures "
        "the server-side Supabase service-role connection. Each investigation will fail "
        "closed without a successful one-time allowance reservation."
    )

# Public-beta notice and affirmative acknowledgement for non-owner accounts.
if not owner_unlimited and not st.session_state.get("gtr_beta_notice_accepted", False):
    render_gtr_cover(authenticated=True)
    st.stop()

if "history" not in st.session_state:
    st.session_state.history = []
if "last" not in st.session_state:
    st.session_state.last = None
if "last_profile" not in st.session_state:
    st.session_state.last_profile = None
if "last_checked" not in st.session_state:
    st.session_state.last_checked = None
if "watchlist" not in st.session_state:
    st.session_state.watchlist = []
if "urlscan_submissions" not in st.session_state:
    st.session_state.urlscan_submissions = {}
if "message_review" not in st.session_state:
    st.session_state.message_review = None

def metric(label, value, foot):
    # These cards use HTML for styling. Escape every dynamic value because
    # indicator text and provider fields may be user-controlled/untrusted.
    safe_label = html_text(label)
    safe_value = html_text(value)
    safe_foot = html_text(foot)
    st.markdown(
        f'<div class="gtr-card"><div class="gtr-card-label">{safe_label}</div>'
        f'<div class="gtr-card-value">{safe_value}</div><div class="gtr-card-foot">{safe_foot}</div></div>',
        unsafe_allow_html=True
    )

def render_gtr_page_hero(kicker, title, highlight, subtitle, icon, tags=()):
    """Render a shared GTR hero banner with the homepage navy/saffron/green system."""
    tags_html = "".join(
        '<span>' + html_text(tag) + '</span>' for tag in (tags or [])
    )
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-shared-hero{position:relative;isolation:isolate;display:grid;
          grid-template-columns:minmax(0,1fr) 115px;align-items:center;gap:16px;
          overflow:hidden;margin:0 0 15px;padding:21px 25px;
          border:1px solid #174B70;border-left:6px solid #F29A2E;border-radius:20px;
          background:radial-gradient(circle at 93% 18%,rgba(0,188,234,.25),transparent 28%),
          radial-gradient(circle at 5% 110%,rgba(244,145,37,.22),transparent 25%),
          linear-gradient(112deg,#061D39 0%,#0B3158 58%,#073C56 100%);
          box-shadow:0 12px 27px rgba(10,39,65,.16);}
        .gtr-shared-kicker{color:#FFD178;font-size:10px;font-weight:950;letter-spacing:2px;margin-bottom:7px;}
        .gtr-shared-title{color:#FFFFFF;font-size:clamp(29px,3vw,42px);font-weight:950;
          line-height:1.1;letter-spacing:-.85px;}
        .gtr-shared-title span{color:#FFD05B;}
        .gtr-shared-subtitle{margin-top:7px;color:#E4F0F8;font-size:14px;line-height:1.5;font-weight:550;max-width:980px;}
        .gtr-shared-tags{display:flex;flex-wrap:wrap;gap:7px;margin-top:12px;}
        .gtr-shared-tags span{padding:5px 9px;border:1px solid rgba(230,244,252,.25);
          border-radius:999px;background:rgba(255,255,255,.09);color:#F6FAFD;font-size:9px;font-weight:900;}
        .gtr-shared-icon{display:flex;align-items:center;justify-content:center;min-width:0;
          font-size:72px;filter:drop-shadow(0 8px 15px rgba(0,0,0,.3));}
        @media(max-width:780px){.gtr-shared-hero{grid-template-columns:1fr;padding:18px;}
          .gtr-shared-icon{display:none;}.gtr-shared-title{font-size:28px;}}
        </style>
        """)
        + '<section class="gtr-shared-hero"><div>'
        + '<div class="gtr-shared-kicker">' + html_text(kicker) + '</div>'
        + '<div class="gtr-shared-title">' + html_text(title) + ' <span>' + html_text(highlight) + '</span></div>'
        + '<div class="gtr-shared-subtitle">' + html_text(subtitle) + '</div>'
        + ('<div class="gtr-shared-tags">' + tags_html + '</div>' if tags_html else '')
        + '</div><div class="gtr-shared-icon" aria-hidden="true">' + html_text(icon) + '</div></section>',
        unsafe_allow_html=True,
    )


def render_dark_web_alert(assessment, context=""):
    """Show cautious, explicit dark-web indicators without claiming a live dark-web scan."""
    assessment = assessment if isinstance(assessment, dict) else {}
    signals = assessment.get("signals") or []
    mention_only = bool(assessment.get("mention_only"))
    status = str(assessment.get("status") or "NO DARK-WEB INDICATOR FOUND IN SUPPLIED TEXT")
    if signals:
        variant = "alert"
        heading = "DARK WEB SIGNAL ALERT"
        summary = "Potential dark-web indicators were found in the submitted text or public indicator fields. This is not proof that the data or service is present on the dark web."
    elif mention_only:
        variant = "mention"
        heading = "DARK WEB MENTION — NOT CONFIRMED"
        summary = "The text mentions the dark web, but no strong indicator pattern was found. A mention alone is not evidence of a breach or dark-web listing."
    else:
        variant = "clear"
        heading = "NO DARK WEB SIGNAL FOUND IN THE SUBMITTED TEXT"
        summary = "GTR did not find the indicator patterns listed below. This is not a dark-web search and does not prove that information has never been exposed."
    key_html = "".join(
        '<span class="gtr-darkweb-key">' + html_text(item.get("key", "")) + '</span>'
        for item in signals
    )
    detail_html = "".join(
        '<div class="gtr-darkweb-signal"><strong>' + html_text(item.get("title", "Indicator"))
        + '</strong><span>' + html_text(item.get("explanation", ""))
        + '</span><small>KEY: ' + html_text(item.get("key", "")) + ' · ' + html_text(item.get("strength", "Indicator")) + '</small></div>'
        for item in signals
    )
    context_html = (
        '<div class="gtr-darkweb-context">' + html_text(context) + '</div>'
        if context else ""
    )
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-darkweb-panel{margin:13px 0 16px;padding:16px 18px;border:1px solid transparent;
          border-radius:16px;box-shadow:0 7px 19px rgba(18,48,75,.08);}
        .gtr-darkweb-panel.alert{background:linear-gradient(110deg,#FFF0ED,#FFF8F5);
          border-color:#E9AAA1;border-left:6px solid #C9342C;}
        .gtr-darkweb-panel.mention{background:linear-gradient(110deg,#FFF6E4,#FFFCF4);
          border-color:#EBD29A;border-left:6px solid #D28B21;}
        .gtr-darkweb-panel.clear{background:linear-gradient(110deg,#EDF5FB,#F9FBFD);
          border-color:#C9DCE9;border-left:6px solid #397EA8;}
        .gtr-darkweb-heading{display:flex;align-items:center;gap:10px;color:#183B58;
          font-size:15px;font-weight:950;line-height:1.3;}
        .gtr-darkweb-panel.alert .gtr-darkweb-heading{color:#9F2724;}
        .gtr-darkweb-copy{margin-top:6px;color:#3C5364;font-size:12px;line-height:1.5;font-weight:600;}
        .gtr-darkweb-source{margin-top:9px;padding:8px 10px;border-radius:9px;
          background:rgba(255,255,255,.72);color:#5B6570;font-size:10px;line-height:1.45;}
        .gtr-darkweb-keys{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px;}
        .gtr-darkweb-key{padding:5px 8px;border-radius:7px;background:#6B2528;color:#FFFFFF;
          font:800 9px/1.25 ui-monospace,Consolas,monospace;overflow-wrap:anywhere;}
        .gtr-darkweb-signals{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:11px;}
        .gtr-darkweb-signal{padding:10px 11px;border:1px solid rgba(158,72,68,.18);
          border-radius:11px;background:rgba(255,255,255,.78);}
        .gtr-darkweb-signal strong{display:block;color:#7E2925;font-size:12px;font-weight:950;}
        .gtr-darkweb-signal span{display:block;margin-top:4px;color:#4F5660;font-size:11px;line-height:1.45;}
        .gtr-darkweb-signal small{display:block;margin-top:6px;color:#8B504A;font:800 9px/1.3 ui-monospace,Consolas,monospace;}
        .gtr-darkweb-context{margin-top:8px;color:#607484;font-size:10px;font-weight:700;}
        @media(max-width:700px){.gtr-darkweb-signals{grid-template-columns:1fr;}.gtr-darkweb-panel{padding:13px;}}
        </style>
        """)
        + '<section class="gtr-darkweb-panel ' + variant + '">'
        + '<div class="gtr-darkweb-heading">' + ('🚨' if signals else ('⚠️' if mention_only else '🔎'))
        + html_text(heading) + '</div>'
        + '<div class="gtr-darkweb-copy">' + html_text(summary) + '</div>'
        + ('<div class="gtr-darkweb-keys">' + key_html + '</div>' if key_html else '')
        + ('<div class="gtr-darkweb-signals">' + detail_html + '</div>' if detail_html else '')
        + '<div class="gtr-darkweb-source"><strong>Source status:</strong> '
        + html_text(assessment.get("verification", "Text pattern analysis only."))
        + '</div>' + context_html + '</section>',
        unsafe_allow_html=True,
    )


def render_dark_web_watch_guide():
    """Explain which observable situations create dark-web signal keys."""
    items = [
        ("DARK_WEB_ONION_LINK", ".onion hidden-service address"),
        ("DARK_WEB_STOLEN_CREDENTIALS", "Usernames, passwords or login details advertised for sale"),
        ("DARK_WEB_DATABASE_DUMP", "Leaked customer, employee or member database / combo list"),
        ("DARK_WEB_RANSOMWARE_LEAK", "Ransomware leak-site, exfiltration or extortion claim"),
        ("DARK_WEB_INITIAL_ACCESS_BROKER", "RDP, VPN, SSH or company access offered for sale"),
        ("DARK_WEB_INFOSTEALER_LOGS", "Browser cookies, session tokens or infostealer logs"),
        ("DARK_WEB_PII_EXPOSURE", "Aadhaar, PAN, bank/card or other personal data offered as a leak"),
        ("DARK_WEB_MARKETPLACE_SALE", "Darknet / onion marketplace connected to stolen data or services"),
    ]
    rows = "".join(
        '<div class="gtr-darkweb-guide-row"><code>' + html_text(key)
        + '</code><span>' + html_text(description) + '</span></div>'
        for key, description in items
    )
    st.markdown(
        '<style>.gtr-darkweb-guide{margin:12px 0;padding:14px 16px;border:1px solid #D5E2EA;'
        'border-top:4px solid #E9A12E;border-radius:14px;background:linear-gradient(145deg,#FFFFFF,#F5F9FC);}'
        '.gtr-darkweb-guide-title{color:#173F5C;font-size:14px;font-weight:950;margin-bottom:8px;}'
        '.gtr-darkweb-guide-row{display:grid;grid-template-columns:minmax(210px, .9fr) 1.5fr;gap:10px;'
        'padding:7px 0;border-bottom:1px solid #E6EDF1;align-items:center;}'
        '.gtr-darkweb-guide-row:last-child{border-bottom:0;}'
        '.gtr-darkweb-guide-row code{color:#8F312D;font-size:10px;font-weight:850;overflow-wrap:anywhere;}'
        '.gtr-darkweb-guide-row span{color:#465E70;font-size:11px;line-height:1.4;}'
        '@media(max-width:700px){.gtr-darkweb-guide-row{grid-template-columns:1fr;gap:3px;}}</style>'
        '<section class="gtr-darkweb-guide"><div class="gtr-darkweb-guide-title">Dark Web indicators GTR recognises</div>'
        + rows + '</section>',
        unsafe_allow_html=True,
    )



@st.cache_data(ttl=600, show_spinner=False)
def get_dark_web_watch_snapshot():
    """Cache Ransomware.live records for 10 minutes; the API key remains server-side."""
    return fetch_ransomware_live_victims(get_secret("RANSOMWARE_LIVE_API_KEY"))


@st.fragment(run_every="10m")
def render_dark_web_watch_feed():
    """Show provider-attributed ransomware leak-site claims and watch-term alerts."""
    snapshot = get_dark_web_watch_snapshot()
    if not snapshot.get("configured"):
        st.markdown(
            '<div class="gtr-darkweb-setup"><strong>LIVE DARK-WEB FEED NOT CONNECTED</strong>'
            '<p>GTR can display verified-source ransomware leak-site sightings after a provider key is configured. '
            'The live provider is not connected to this deployment yet.</p></div>',
            unsafe_allow_html=True,
        )
        st.markdown("**Enable the live feed**")
        st.write(
            "1. Create an API account with Ransomware.live and obtain an API key. "
            "2. In Render, open your GTR web service → Environment. "
            "3. Add the environment variable `RANSOMWARE_LIVE_API_KEY` with the key value. "
            "4. Save changes and redeploy the service."
        )
        st.link_button("Ransomware.live API & account ↗", "https://api-pro.ransomware.live/docs")
        st.caption(
            "Without this key, GTR can still recognise dark-web wording patterns in submitted text, "
            "but it cannot fetch ongoing ransomware leak-site reports."
        )
        return

    items = snapshot.get("items", [])
    if snapshot.get("status") == "Temporarily unavailable":
        st.warning(
            "The Ransomware.live feed could not be refreshed: "
            + str(snapshot.get("message", "Provider temporarily unavailable"))
        )
        return

    st.caption(
        "Source: Ransomware.live · "
        + str(snapshot.get("status", "Unknown"))
        + " · Last successful retrieval: "
        + str(snapshot.get("fetched_at", "not available"))[:19].replace("T", " ")
        + " UTC"
    )
    st.warning(
        "These are ransomware-group leak-site claims reported by an external intelligence provider. "
        "A listing is not proof that the named organisation was breached or that the stolen data is authentic. "
        "GTR does not open Tor links or download alleged stolen data."
    )

    group_count = len({item.get("group") for item in items if item.get("group")})
    country_count = len({item.get("country") for item in items if item.get("country") and item.get("country") != "Not supplied"})
    metric_cols = st.columns(3, gap="small")
    metric_cols[0].metric("Provider-reported posts", len(items))
    metric_cols[1].metric("Ransomware groups", group_count)
    metric_cols[2].metric("Countries referenced", country_count)

    if not items:
        st.info(
            "No victim posts were returned for the current month. This does not prove that no dark-web exposure exists."
        )
        return

    # User-defined watch terms are held only in the current Streamlit session.
    watch_input = st.text_input(
        "Organisations, domains or sectors to watch (comma-separated)",
        value=", ".join(st.session_state.get("gtr_dark_web_watch_terms", [])),
        placeholder="example.in, company name, banking",
        key="gtr_dark_web_watch_input",
        help="Use public company names or domains only. Do not enter passwords, personal IDs or private data.",
    )
    if st.button("Save watch terms", key="gtr_dark_web_save_terms", type="secondary"):
        terms = [term.strip()[:100] for term in watch_input.split(",") if len(term.strip()) >= 3]
        st.session_state["gtr_dark_web_watch_terms"] = terms[:20]
        st.success("Saved " + str(len(terms[:20])) + " watch term(s) for this browser session.")

    watch_terms = st.session_state.get("gtr_dark_web_watch_terms", [])
    session_seen_key = "gtr_dark_web_seen_ransomware_ids"
    current_ids = {item.get("id") for item in items if item.get("id")}
    if session_seen_key not in st.session_state:
        # Establish a baseline on first visit; historic items should not be mislabelled as new.
        st.session_state[session_seen_key] = list(current_ids)
        new_items = []
    else:
        previous_ids = set(st.session_state.get(session_seen_key, []))
        new_items = [item for item in items if item.get("id") and item["id"] not in previous_ids]
        st.session_state[session_seen_key] = list((previous_ids | current_ids))[-1000:]

    new_matches = match_watch_terms(new_items, watch_terms)
    current_matches = match_watch_terms(items, watch_terms)
    if new_matches:
        st.error(
            "🚨 NEW DARK-WEB SOURCE ALERT: "
            + str(len(new_matches))
            + " new Ransomware.live listing(s) match your saved watch terms: "
            + ", ".join(sorted({term for item in new_matches for term in item.get("matched_watch_terms", [])}))
        )
    elif new_items:
        st.info(
            str(len(new_items))
            + " new ransomware leak-site listing(s) detected in the provider feed. Review the entries below."
        )

    filter_col, count_col = st.columns([2, 1], gap="small")
    countries = sorted({str(item.get("country", "Not supplied")) for item in items})
    with filter_col:
        selected_country = st.selectbox(
            "Filter by reported country",
            ["All countries"] + countries,
            key="gtr_dark_web_country_filter",
        )
    with count_col:
        st.markdown(
            '<div class="gtr-darkweb-live-label">🔴 DARK WEB SOURCE MATCH</div>',
            unsafe_allow_html=True,
        )

    visible = items if selected_country == "All countries" else [
        item for item in items if str(item.get("country", "Not supplied")) == selected_country
    ]
    if watch_terms:
        st.caption(
            str(len(current_matches))
            + " current listing(s) match your saved watch terms. "
            + str(len(new_matches))
            + " of these are newly seen during this page session."
        )
    else:
        st.caption("Save watch terms to receive an on-screen alert when a new provider listing mentions them.")

    for item in visible[:40]:
        watch_hits = item.get("matched_watch_terms", [])
        with st.container(border=True):
            st.markdown(
                '<div class="gtr-darkweb-live-card">'
                '<div class="gtr-darkweb-live-kicker">🔴 DARK WEB SOURCE MATCH · RANSOMWARE.LIVE</div>'
                '<div class="gtr-darkweb-live-title">' + html_text(item.get("website", "Organisation not named")) + '</div>'
                '<div class="gtr-darkweb-live-tags">'
                '<span>GROUP: ' + html_text(item.get("group", "Not supplied")) + '</span>'
                '<span>COUNTRY: ' + html_text(item.get("country", "Not supplied")) + '</span>'
                '<span>SECTOR: ' + html_text(item.get("sector", "Not supplied")) + '</span>'
                '<span>REPORTED: ' + html_text(item.get("discovered", "Date not supplied")) + '</span>'
                '</div></div>',
                unsafe_allow_html=True,
            )
            st.write(item.get("description") or "No additional public description supplied.")
            if watch_hits:
                st.error("Matches your watch terms: " + ", ".join(watch_hits))
            if item.get("post_reference"):
                st.caption(item["post_reference"])
            st.caption(item.get("verification", "Provider-reported claim; verify independently."))
            st.link_button("View provider information ↗", item.get("source_url", "https://www.ransomware.live"), use_container_width=False)


def render_dark_web_watch_page():
    render_gtr_page_hero(
        "GTR / DARK WEB WATCH",
        "Dark Web",
        "threat watch.",
        "See ongoing ransomware leak-site claims, identify provider-attributed dark-web reports and watch for new listings that mention an organisation or domain.",
        "🕸️",
        tags=("PROVIDER-ATTRIBUTED ALERTS", "RANSOMWARE LEAK-SITE WATCH", "NEW-MATCH NOTICES"),
    )
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-darkweb-setup{margin:8px 0 14px;padding:17px 19px;border:1px solid #E5B6AC;
          border-left:6px solid #C9342C;border-radius:15px;background:linear-gradient(110deg,#FFF0ED,#FFFAF8);
          color:#493A3D;line-height:1.55;}
        .gtr-darkweb-setup strong{display:block;color:#A62D2B;font-size:14px;font-weight:950;letter-spacing:.7px;}
        .gtr-darkweb-setup p{margin:6px 0 0;font-size:13px;}
        .gtr-darkweb-live-label{margin-top:29px;padding:9px 10px;border-radius:10px;background:#7B242B;
          color:#FFFFFF;text-align:center;font-size:10px;font-weight:950;letter-spacing:.8px;}
        .gtr-darkweb-live-card{margin:0 0 7px;padding:12px 14px;border:1px solid #E4B7B0;
          border-left:5px solid #C9342C;border-radius:12px;background:linear-gradient(110deg,#FFF2EF,#FFFFFF);}
        .gtr-darkweb-live-kicker{color:#A72B29;font-size:9px;font-weight:950;letter-spacing:1.2px;}
        .gtr-darkweb-live-title{color:#213E57;font-size:19px;font-weight:950;margin-top:5px;line-height:1.25;}
        .gtr-darkweb-live-tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:9px;}
        .gtr-darkweb-live-tags span{padding:5px 7px;border-radius:7px;background:#173D5C;color:#FFFFFF;
          font-size:9px;font-weight:850;letter-spacing:.25px;}
        </style>
        """),
        unsafe_allow_html=True,
    )
    refresh_col, refresh_note = st.columns([1.2, 4], gap="small", vertical_alignment="center")
    with refresh_col:
        if st.button("↻ Refresh dark-web feed", type="primary", use_container_width=True, key="gtr_darkweb_refresh"):
            get_dark_web_watch_snapshot.clear()
            st.rerun()
    with refresh_note:
        st.caption("Auto-refreshes every 10 minutes while this page is open. Watch terms and newly seen alert state are held in this browser session.")
    render_dark_web_watch_feed()
    st.markdown("### What counts as a dark-web indicator?")
    render_dark_web_watch_guide()
    st.info(
        "Coverage note: this live integration monitors ransomware leak-site victim claims supplied by Ransomware.live. "
        "It is not a complete search of dark-web marketplaces, stolen-card shops, private forums or every scam operation. "
        "For broader credentials and stealer-log monitoring, GTR will need a separately licensed exposure-intelligence provider."
    )




def render_personal_exposure_page(darkweb_mode=False):
    """Show account-owner exposure results from indexed breach sources; never expose stolen values."""
    if darkweb_mode:
        render_gtr_page_hero(
            "GTR / PERSONAL DARK-WEB EXPOSURE",
            "Check your",
            "data exposure.",
            "Review whether your verified Google email appears in indexed breach-intelligence sources, understand the exposed information categories and get practical recovery steps.",
            "🕸️",
            tags=("YOUR VERIFIED EMAIL ONLY", "ONE FREE REPORT", "₹59 SINGLE REPORT", "₹149 FOR THREE"),
        )
    else:
        render_gtr_page_hero(
            "GTR / PERSONAL DATA EXPOSURE",
            "Find your",
            "data exposure.",
            "Check your verified account email against indexed breach sources, see which information categories may have been exposed and get a practical recovery plan.",
            "🪪",
            tags=("ONE FREE REPORT", "₹59 SINGLE REPORT", "₹149 FOR THREE"),
        )
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-exposure-note{display:flex;gap:11px;align-items:flex-start;margin:8px 0 13px;padding:13px 15px;
          border:1px solid #C8DDED;border-left:5px solid #2E84B8;border-radius:13px;
          background:linear-gradient(100deg,#EAF4FC,#F8FBFE);color:#36566D;font-size:12px;line-height:1.5;}
        .gtr-exposure-note strong{color:#174C73;}
        .gtr-exposure-card{margin:9px 0;padding:16px 18px;border:1px solid #D4E2EA;border-top:4px solid #EFA333;
          border-radius:16px;background:linear-gradient(145deg,#FFFFFF,#F6F9FB);
          box-shadow:0 8px 20px rgba(20,51,74,.07);}
        .gtr-exposure-email{padding:12px 14px;border:1px solid #BFD6E5;border-radius:12px;
          background:linear-gradient(100deg,#EDF6FC,#FFFFFF);color:#173D5A;font-size:15px;font-weight:850;}
        .gtr-exposure-result{padding:17px 18px;border:1px solid #D4E2EA;border-left:6px solid #2E84B8;
          border-radius:15px;background:linear-gradient(110deg,#EFF7FC,#FFFFFF);}
        .gtr-exposure-result.high{border-left-color:#C9342C;background:linear-gradient(110deg,#FFF0ED,#FFFFFF);}
        .gtr-exposure-result.found{border-left-color:#E49A2C;background:linear-gradient(110deg,#FFF7E8,#FFFFFF);}
        .gtr-exposure-result-title{font-size:22px;font-weight:950;color:#173D5A;line-height:1.2;}
        .gtr-exposure-result.high .gtr-exposure-result-title{color:#A72D2B;}
        .gtr-exposure-result-copy{margin-top:6px;color:#40596B;font-size:13px;line-height:1.5;}
        .gtr-exposure-category{display:inline-block;margin:3px 4px 3px 0;padding:5px 9px;border-radius:999px;
          border:1px solid #D5E2EA;background:#EDF4F8;color:#244D67;font-size:11px;font-weight:750;}
        .gtr-exposure-pack{height:100%;padding:15px 16px;border-radius:15px;border:1px solid #D8E4EA;
          background:linear-gradient(145deg,#FFFFFF,#F5F9FC);}
        .gtr-exposure-pack.single{border-top:4px solid #EFA333;}
        .gtr-exposure-pack.triple{border-top:4px solid #218457;}
        .gtr-exposure-pack-price{font-size:28px;font-weight:1000;color:#173D5A;line-height:1.15;}
        .gtr-exposure-pack-copy{color:#496173;font-size:12px;line-height:1.45;margin-top:5px;}
        @media(max-width:720px){.gtr-exposure-card{padding:13px!important;}.gtr-exposure-result-title{font-size:19px;}}
        </style>
        """),
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="gtr-exposure-note"><span>🔐</span><div><strong>Identity protection:</strong> GTR checks only the Google email you have verified by signing in. Your optional name is used only to personalise the recovery guidance. The selected breach-search provider receives your email only after you give consent. GTR does not retrieve or display leaked passwords or stolen record values.</div></div>',
        unsafe_allow_html=True,
    )
    st.markdown("**Verified Google account email**")
    st.markdown('<div class="gtr-exposure-email">✉️  ' + html_text(google_email) + '  ·  Google verified</div>', unsafe_allow_html=True)
    st.caption("To check a different email address, that address would first need its own ownership-verification step. GTR does not allow name-only lookups of other people.")
    if darkweb_mode:
        st.info(
            "This is a source-indexed exposure check, not a live search of every dark-web or "
            "deep-web forum. The current provider connection searches only the Google-verified "
            "email shown above. Your optional name is used only to personalise the recovery plan; "
            "it is not searched. Phone-number searches are not enabled."
        )

    hibp_key = get_secret("HIBP_API_KEY")
    try:
        balance = get_exposure_access(st.secrets, google_email)
    except PaymentGatewayError as exc:
        st.error(str(exc))
        st.info("The GTR owner must run database/personal_exposure_payments.sql in Supabase before this feature can issue free reports or paid credits.")
        return

    free_report_available = bool(balance.get("free_report_available"))
    available_credits = int(balance.get("available_credits") or 0)
    # Keep the complimentary lookup on LeakCheck Public API so it needs no paid key.
    # Paid reports use HIBP only when the owner has configured a valid HIBP key.
    provider_is_hibp = (not free_report_available and available_credits > 0 and hibp_configured(hibp_key))
    provider_name = "Have I Been Pwned (HIBP)" if provider_is_hibp else "LeakCheck Public API"
    provider_slug = "hibp" if provider_is_hibp else "leakcheck"

    st.caption(
        "Free email checks use the LeakCheck Public API (no API key required). "
        + ("Paid report credits will use HIBP because its API key is configured." if provider_is_hibp
           else "LeakCheck is also used for any additional report when HIBP is not configured.")
    )
    st.markdown(
        '<span style="font-size:11px;color:#60798A">Free-source attribution: '
        '<a href="https://leakcheck.io/" target="_blank" rel="noopener noreferrer">Powered by LeakCheck</a>.</span>',
        unsafe_allow_html=True,
    )

    balance_cols = st.columns(3, gap="small")
    balance_cols[0].metric("Free report", "Available" if balance.get("free_report_available") else "Used" if balance.get("free_status") == "used" else "In progress")
    balance_cols[1].metric("Paid reports", int(balance.get("available_credits") or 0))
    balance_cols[2].metric("Single report", "₹59")

    last_report = st.session_state.get("gtr_personal_exposure_last_report")
    if balance.get("free_report_in_progress"):
        st.info("An exposure report is already being checked for this account. Please wait for it to finish.")
    elif balance.get("free_report_available") or int(balance.get("available_credits") or 0) > 0:
        with st.container(border=True):
            st.markdown("**Prepare your personalised exposure report**")
            display_name = st.text_input(
                "Your name (optional; used only in the report)",
                key="gtr_exposure_display_name",
                max_chars=100,
                placeholder="Enter your name",
            )
            consent = st.checkbox(
                f"I authorise GTR to send my verified Google email address to {provider_name} for this exposure check. I understand that this provider will receive the email address. GTR displays breach-source names and data categories only; it does not display the underlying leaked values or passwords.",
                key=f"gtr_exposure_consent_{provider_slug}",
            )
            if st.button(
                "🔎  Generate my exposure report",
                type="primary",
                use_container_width=True,
                disabled=not consent,
                key="gtr_generate_exposure_report",
            ):
                reservation = {"status": "error"}
                reservation_id = None
                try:
                    reservation = reserve_exposure_report(st.secrets, google_email)
                    if reservation.get("status") != "reserved":
                        if reservation.get("status") == "payment_required":
                            st.warning("Your free report has been used and there are no paid report credits. Choose a report pack below.")
                        elif reservation.get("status") == "in_progress":
                            st.info("An exposure report is already running for this account.")
                        else:
                            st.error("GTR could not reserve the report. No external data-leak lookup was started.")
                    else:
                        reservation_id = reservation.get("reservation_id")
                        with st.spinner("Checking " + provider_name + " breach records and preparing your recovery guidance..."):
                            if provider_is_hibp:
                                report = search_email_exposure(google_email, hibp_key, display_name)
                            else:
                                report = search_email_exposure_public(google_email, display_name)
                        completed = finish_exposure_report(st.secrets, google_email, reservation_id)
                        if not completed:
                            release_exposure_report(st.secrets, google_email, reservation_id)
                            st.error("The report was retrieved, but GTR could not safely confirm the report-credit transaction. Please refresh the balance before trying again.")
                        else:
                            report["access_type"] = reservation.get("access_type")
                            st.session_state["gtr_personal_exposure_last_report"] = report
                            st.success("Your exposure report is ready. " + ("Your complimentary report has been used." if reservation.get("access_type") == "free" else "One paid report credit has been used."))
                            st.rerun()
                except ExposureProviderError as exc:
                    if reservation_id:
                        release_exposure_report(st.secrets, google_email, reservation_id)
                    st.error(str(exc))
                except PaymentGatewayError as exc:
                    if reservation_id:
                        release_exposure_report(st.secrets, google_email, reservation_id)
                    st.error("GTR could not complete the report or update its access balance. Any reserved report access has been released where possible. " + str(exc))
                except Exception:
                    if reservation_id:
                        release_exposure_report(st.secrets, google_email, reservation_id)
                    st.error("The exposure report could not be completed. Your free report or paid credit has been released where possible. Please try again.")
    elif not balance.get("free_report_available") and int(balance.get("available_credits") or 0) <= 0:
        st.markdown("### Your complimentary report has been used")
        st.write("Choose one additional report or save with a three-report pack. Reports are for the verified Google email shown above.")
        pack_cols = st.columns(2, gap="medium")
        pack_choices = [
            ("single", "One report", "₹59", "One additional personalised report", "Buy one report"),
            ("triple", "Three reports", "₹149", "Save ₹28 compared with three single reports", "Buy three reports"),
        ]
        for col, (key, title, price, description, button_label) in zip(pack_cols, pack_choices):
            with col:
                css_class = "single" if key == "single" else "triple"
                st.markdown(
                    f'<div class="gtr-exposure-pack {css_class}"><strong>{html_text(title)}</strong>'
                    f'<div class="gtr-exposure-pack-price">{html_text(price)}</div>'
                    f'<div class="gtr-exposure-pack-copy">{html_text(description)}</div></div>',
                    unsafe_allow_html=True,
                )
                if st.button(button_label, key=f"gtr_buy_exposure_{key}", use_container_width=True, type="primary" if key == "triple" else "secondary"):
                    try:
                        checkout = create_exposure_payment_link(st.secrets, google_email, key)
                        st.session_state["gtr_exposure_checkout"] = checkout
                        st.success("Your secure Razorpay checkout is ready.")
                        st.rerun()
                    except PaymentGatewayError as exc:
                        st.error(str(exc))

    # Show pending links even after a page refresh. Credits are issued only after
    # GTR fetches the link from Razorpay and confirms its paid status and amount.
    try:
        pending_links = list_pending_exposure_payment_links(st.secrets, google_email)
    except PaymentGatewayError:
        pending_links = []
    current_checkout = st.session_state.get("gtr_exposure_checkout") or {}
    if pending_links or current_checkout.get("short_url"):
        st.markdown("### Complete or verify a payment")
        for row in pending_links:
            cols = st.columns([1.4, 1.1, 1.1], gap="small")
            cols[0].write("**" + html_text("₹" + f"{int(row.get('amount_paise') or 0) / 100:.0f}") + "** · " + str(row.get("credit_quantity", 0)) + " report credit(s)")
            cols[1].link_button("Open Razorpay", row["short_url"], use_container_width=True)
            if cols[2].button("Verify payment", key="gtr_verify_exposure_"+row["payment_link_id"], use_container_width=True):
                try:
                    verified = verify_exposure_payment_link(st.secrets, google_email, row["payment_link_id"])
                    if verified.get("credited") or verified.get("status") == "paid":
                        st.success(verified.get("message", "Payment verified."))
                        st.session_state.pop("gtr_exposure_checkout", None)
                        st.rerun()
                    else:
                        st.warning(verified.get("message", "Payment is not yet confirmed. No credits were issued."))
                except PaymentGatewayError as exc:
                    st.error(str(exc))
    if last_report:
        st.divider()
        recovery = last_report.get("recovery_plan") or {}
        risk = str(recovery.get("risk") or "No known match")
        result_class = "high" if risk == "High exposure" else "found" if risk == "Exposure found" else ""
        heading = "No matching breach records found" if risk == "No known match" else risk
        st.markdown(
            f'<section class="gtr-exposure-result {result_class}">'
            f'<div class="gtr-exposure-result-title">{html_text(heading)}</div>'
            f'<div class="gtr-exposure-result-copy">Checked: {html_text(last_report.get("email", ""))} · '
            f'{int(recovery.get("breach_count") or 0)} matching breach record(s). This is a provider-indexed exposure check, not proof that an account is safe or compromised.</div>'
            f'</section>',
            unsafe_allow_html=True,
        )
        metric_cols = st.columns(3, gap="small")
        metric_cols[0].metric("Breach records", int(recovery.get("breach_count") or 0))
        metric_cols[1].metric("Data categories", len(recovery.get("matched_data_classes") or []))
        metric_cols[2].metric("Risk assessment", risk)
        if recovery.get("matched_data_classes"):
            st.markdown("**Information categories reported in the matching breaches**")
            st.markdown(
                "".join('<span class="gtr-exposure-category">' + html_text(item) + '</span>' for item in recovery["matched_data_classes"]),
                unsafe_allow_html=True,
            )
        if last_report.get("breaches"):
            st.markdown("### Breach sources")
            report_source = str(last_report.get("source") or "Exposure provider")
            for breach in last_report["breaches"]:
                with st.container(border=True):
                    if report_source == "Have I Been Pwned":
                        source_label = "HIBP verified" if breach.get("is_verified") else "HIBP unverified"
                    else:
                        source_label = "LeakCheck source"
                    st.markdown("**" + html_text(breach.get("title")) + "**  ·  " + html_text(source_label))
                    if report_source == "Have I Been Pwned":
                        st.caption(
                            "Domain: " + (html_text(breach.get("domain")) or "not supplied")
                            + " · Breach date: " + (html_text(breach.get("breach_date")) or "not supplied")
                            + " · Added to HIBP: " + (html_text(breach.get("added_date")) or "not supplied")
                        )
                    else:
                        st.caption("Reported breach date: " + (html_text(breach.get("breach_date")) or "not supplied"))
                    if breach.get("data_classes"):
                        st.write("Reported categories: " + ", ".join(breach["data_classes"]))
        else:
            st.info(str(last_report.get("source") or "The provider") + " returned no matching publicly searchable breach records for this email. This does not establish that no data has ever been exposed.")
        st.markdown("### " + html_text(recovery.get("greeting") or "Your personalised recovery plan"))
        for action in recovery.get("actions", []):
            with st.container(border=True):
                st.markdown("**" + html_text(action.get("priority")) + " · " + html_text(action.get("title")) + "**")
                st.write(action.get("detail", ""))
        st.caption(last_report.get("scope_note", ""))
        source_name = str(last_report.get("source") or "Exposure intelligence provider")
        source_url = html_text(last_report.get("source_url") or "https://leakcheck.io/")
        st.markdown(
            'Breach data source: <a href="' + source_url + '" target="_blank" rel="noopener noreferrer">'
            + html_text(source_name) + '</a>.',
            unsafe_allow_html=True,
        )
        st.caption("The report is held only in this browser session. GTR does not store breach results or stolen passwords in its database.")

    st.caption(
        "This first release checks only the signed-in account's email against the selected provider's indexed breach records. "
        "It does not search every dark-web marketplace, private forum or ransomware leak site. "
        "Stealer-log monitoring and cross-email identity matching require additional provider permissions and ownership checks."
    )

def provider_status():
    return {
        "ThreatFox": bool(get_secret("ABUSECH_AUTH_KEY")),
        "URLhaus": bool(get_secret("ABUSECH_AUTH_KEY")),
        "AbuseIPDB": bool(get_secret("ABUSEIPDB_API_KEY")),
        "VirusTotal": bool(get_secret("VIRUSTOTAL_API_KEY")),
        "MalwareBazaar": bool(get_secret("ABUSECH_AUTH_KEY")),
        "Ransomware.live dark-web watch": ransomware_live_configured(get_secret("RANSOMWARE_LIVE_API_KEY")),
        "LeakCheck Public email exposure (no key required)": True,
        "Have I Been Pwned personal exposure (optional paid source)": hibp_configured(get_secret("HIBP_API_KEY")),
        "urlscan.io": urlscan_configured(st.secrets.get("urlscan", {})),
    }

def _show_free_check_block(tool_label, status):
    """Show a clear reason when a per-tool free check cannot be reserved."""
    if status == "already_used":
        st.warning(
            f"You have already used your one free {tool_label} check for this verified Google account. "
            "This tool is now locked for repeat searches on this account. The allowance is one-time, "
            "not a daily reset; signing in again or clearing browser data will not reset it."
        )
        st.info(
            "You can continue to sign in, view your account and browse GTR. Only another "
            "investigation with this tool is blocked."
        )
        st.caption(
            "Personal and Business monthly subscriptions currently do not add extra investigation "
            "searches. Personal Data Leak Check has its own separately priced report credits."
        )
    elif status == "in_progress":
        st.info(f"A {tool_label} check is already running for this Google account.")
    elif status == "attempt_limit_reached":
        st.warning(
            "You have reached the five-attempt daily safety limit for this account. "
            "Please retry tomorrow (India time). Your unused tool allowances remain available."
        )
    elif status == "global_limit_reached":
        st.warning(
            "GTR has reached its shared public-beta capacity for today. "
            "Please retry tomorrow (India time)."
        )
    elif status == "not_configured":
        st.error("The free-check database is not configured. No provider requests were sent.")
    elif status == "unavailable":
        st.error("GTR could not reach the free-check database. No provider requests were sent; please try again.")
    else:
        st.error("GTR could not verify this tool's free allowance. No provider requests were sent.")


def execute_limited_report(operation, tool_key, tool_label, include_ip_profile=False):
    """
    Run a report using one lifetime free check for this tool/account pair.
    Failed or incomplete reports release the free reservation; only complete
    reports consume it. Owners retain unlimited access.
    """
    if owner_unlimited:
        try:
            result = operation()
            profile = None
            if include_ip_profile and isinstance(result, dict) and result.get("type") == "ip":
                profile = fetch_ip_profile(result.get("indicator", ""))
        except Exception:
            st.error("The investigation did not complete. Please try again.")
            return None, None, "failed"

        st.info("Owner account: unlimited investigations. Free-tool entitlements do not apply.")
        if should_send_threat_alert(result, report_complete=report_is_complete(result, profile)):
            alert_status = send_threat_alert(
                google_email, result, alert_settings,
                idempotency_id=f"owner-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}",
            )
            if alert_status == "sent":
                st.success(f"Red threat alert email accepted for delivery to {google_email}.")
        return result, profile, "owner_unlimited"

    allowed, status, reservation_id = reserve_tool_free_check(
        google_email, daily_limit_settings, tool_key
    )
    if not allowed:
        _show_free_check_block(tool_label, status)
        return None, None, "blocked"

    try:
        result = operation()
        profile = None
        if include_ip_profile and isinstance(result, dict) and result.get("type") == "ip":
            profile = fetch_ip_profile(result.get("indicator", ""))
    except Exception:
        release_tool_free_check(
            google_email, daily_limit_settings, tool_key, reservation_id
        )
        st.error(
            f"The {tool_label} check did not complete. Your free {tool_label} allowance "
            "has not been used. Please try again later."
        )
        return None, None, "failed"

    if not report_is_complete(result, profile):
        released = release_tool_free_check(
            google_email, daily_limit_settings, tool_key, reservation_id
        )
        st.warning(
            "This report is incomplete because one or more required intelligence sources did not return a conclusive result. "
            "Your one free check for this tool has **not** been used. You may retry."
            + ("" if released else " The temporary reservation may take up to 30 minutes to expire.")
        )
        return result, profile, "incomplete"

    if not finish_tool_free_check(
        google_email, daily_limit_settings, tool_key, reservation_id
    ):
        st.error(
            "The report was generated, but GTR could not securely record the free-check entitlement. "
            "The result is not displayed to avoid issuing an unrecorded free check. Please contact the owner."
        )
        return None, None, "record_error"

    if should_send_threat_alert(result, report_complete=True):
        alert_status = send_threat_alert(
            google_email,
            result,
            alert_settings,
            idempotency_id=reservation_id,
        )
        if alert_status == "sent":
            st.success(f"Red threat alert email accepted for delivery to {google_email}.")
        elif alert_status == "not_configured":
            st.info(
                "A complete report contains threat-related evidence, but email alerts are not configured yet. "
                "The red result is shown in GTR."
            )
        else:
            st.warning(
                "A complete report contains threat-related evidence, but the email alert could not be submitted. "
                "The red result is shown in GTR."
            )

    st.success(
        f"Your one free {tool_label} check has been used for this verified Google account. "
        "This allowance does not reset daily."
    )
    return result, profile, "free_used"


def execute_limited_message_check(message, sender_details, source_type):
    """Review one pasted message under the account's one-time Message entitlement."""
    if not str(message or "").strip():
        st.warning("Paste the message you received before requesting a review.")
        return None, "invalid_input"

    reservation_id = None
    if not owner_unlimited:
        allowed, status, reservation_id = reserve_tool_free_check(
            google_email, daily_limit_settings, "message"
        )
        if not allowed:
            _show_free_check_block("Message", status)
            return None, "blocked"

    try:
        review = analyse_message(message, sender_details, source_type)
        dark_web = assess_dark_web_indicators(
            str(message or "") + " " + str(sender_details or "")
        )
        review["dark_web"] = dark_web
    except ValueError as exc:
        if reservation_id:
            release_tool_free_check(
                google_email, daily_limit_settings, "message", reservation_id
            )
        st.warning(str(exc))
        return None, "invalid_input"
    except Exception:
        if reservation_id:
            release_tool_free_check(
                google_email, daily_limit_settings, "message", reservation_id
            )
        st.error("The message review did not complete. Your free Message allowance has not been used.")
        return None, "failed"

    if not isinstance(review, dict) or not review.get("level"):
        if reservation_id:
            release_tool_free_check(
                google_email, daily_limit_settings, "message", reservation_id
            )
        st.error("GTR could not complete the message review. Your free Message allowance has not been used.")
        return None, "incomplete"

    if reservation_id and not finish_tool_free_check(
        google_email, daily_limit_settings, "message", reservation_id
    ):
        release_tool_free_check(
            google_email, daily_limit_settings, "message", reservation_id
        )
        st.error("The review was generated, but GTR could not securely record your free Message check. Please contact the owner.")
        return None, "record_error"

    st.session_state.message_review = review
    st.session_state.message_link_country_lookup = None
    st.session_state.history.insert(0, {
        "indicator": "Message review (content not stored)",
        "type": "message",
        "assessment": review.get("level", "Reviewed"),
        "score": "—",
        "dark_web_status": dark_web.get("status", "not_checked"),
        "dark_web_keys": ", ".join(dark_web.get("signal_keys", [])),
        "time": datetime.now(timezone.utc).isoformat(),
    })
    if owner_unlimited:
        st.info("Owner account: unlimited Message reviews.")
    else:
        st.success("Your one free Message check has been used for this verified Google account. This allowance does not reset daily.")
    return review, "completed"

def jump_to_investigation():
    st.session_state["query"] = st.session_state.get("overview_query", "")
    navigate_to("Check a link")

def navigate_to(page_name):
    """Navigate within GTR while preserving a small in-app Back history."""
    current_page = st.session_state.get("page", "Home")
    page_name = str(page_name or "Home")
    if page_name != current_page:
        history = list(st.session_state.get("gtr_page_history", []))
        if not history or history[-1] != current_page:
            history.append(current_page)
        st.session_state["gtr_page_history"] = history[-30:]
    st.session_state["page"] = page_name

def navigate_back():
    """Return to the previous GTR page, or Home when entered directly."""
    history = list(st.session_state.get("gtr_page_history", []))
    current_page = st.session_state.get("page", "Home")
    while history and history[-1] == current_page:
        history.pop()
    target_page = history.pop() if history else "Home"
    st.session_state["gtr_page_history"] = history
    st.session_state["page"] = target_page

def show_historical_references(ip_address):
    records = get_historical_ip_references(ip_address)
    if not records:
        return

    st.markdown("### Historical Threat Research")
    st.caption("Older reporting is shown separately from today's live reputation checks.")
    for record in records:
        with st.container(border=True):
            st.markdown(f"**{record['campaign']}**")
            if record["confidence"] == "Confirmed":
                st.success("Report confidence: Confirmed")
            else:
                st.warning("Report confidence: Probable")
            st.write(record["claim"])
            st.caption(f"Observed: {record['observed_period']} · Report published: {record['published_date']}")
            st.link_button("Read source report — " + record["source_name"], record["source_url"])
            st.caption(record["scope_note"])
    st.info(
        "A historical report may describe infrastructure that is no longer active. "
        "It does not prove current malicious activity, current control or an operator's physical location."
    )

def show_plain_language_graph_guide(ip_address):
    with st.expander("What does this mean? (Simple explanation)", expanded=True):
        st.markdown(
            """
            - **IP address:** Like a street address for a device or server on the internet.
            - **Network / ASN:** The wider internet network that announces the IP. It identifies a network, not the person using the server.
            - **Country:** The country in the internet registration record. It does not prove where a server or person is physically located.
            - **Solid line:** A recorded network fact or an observation the source classifies as confirmed.
            - **Dashed line:** A likely explanation from the source, not a proven fact.
            """
        )
        if ip_address == "89.19.223.126":
            st.markdown(
                """
                **What the Emperador report says**
                - Researchers reported a Cobalt Strike teamserver and an open directory on this IP in October 2026.
                - The report describes Linux ransomware-kit files in that directory.
                - The conclusion that this was Emperador staging infrastructure is assessed as **probable**, not confirmed.
                - GTR's current AbuseIPDB and ThreatFox checks returned no current exact match. That does not cancel out the historical report or prove the IP is safe today.
                """
            )
        elif ip_address == "89.19.223.121":
            st.markdown(
                """
                **What the Emperador report says**
                - This is described as an earlier address with matching SSH and TLS fingerprints.
                - The report considers a move to 89.19.223.126 probable.
                - The report does not establish that this earlier IP hosted the ransomware kit.
                """
            )
        st.info(
            "In one sentence: this graph combines internet-network records with a dated security report. "
            "It is not a live map of criminals or proof that a server is active now."
        )

def show_relationship_graph(ip_address, profile):
    st.markdown("### Infrastructure Relationship Graph")
    st.caption("This graph connects network records and historical research. Different line styles show different levels of evidence.")
    show_plain_language_graph_guide(ip_address)
    st.graphviz_chart(build_ip_relationship_graph(ip_address, profile), use_container_width=True)
    st.markdown(f"[Read the Ransom-ISAC source report]({RANSOM_ISAC_URL})")
    st.caption(
        "Solid connections = registry/routing records or observations the report classifies as confirmed. "
        "Dashed connections = probable assessment by the report author. This graph does not prove current activity or identify an operator."
    )

def show_ip_profile(profile):
    st.markdown("### IP Intelligence Profile")
    st.caption("This section describes the network record. It is not a judgement about the person using the IP.")
    rdap = profile.get("rdap") or {}
    routing = profile.get("routing") or {}

    if rdap:
        st.markdown("**Who is the network registered to? (RDAP)**")

        # Display a real flag image so it is not dependent on emoji/font support.
        country_code = str(rdap.get("Registry country code", "")).strip().lower()
        country_name = rdap.get("Country (registry record)", "Not supplied")
        country_left, country_right = st.columns([0.7, 8])
        with country_left:
            if len(country_code) == 2 and country_code.isalpha():
                flag_url = f"https://flagcdn.com/w80/{country_code}.png"
                try:
                    st.image(flag_url, width=48)
                except Exception:
                    st.markdown(f"**{country_code.upper()}**")
        with country_right:
            st.markdown(f"**{country_name}**")
            st.caption("Country shown in the internet registry record")

        profile_ip = str(profile.get("ip") or "").strip()
        try:
            public_profile_ip = ipaddress.ip_address(profile_ip).is_global
        except ValueError:
            public_profile_ip = False
        if public_profile_ip:
            ip_links = st.columns(3)
            with ip_links[0]:
                st.link_button("IP registry record", f"https://rdap.org/ip/{profile_ip}")
            with ip_links[1]:
                st.link_button("Estimated IP location", f"https://ipinfo.io/{profile_ip}")
            if country_name and country_name != "Not supplied":
                map_url = "https://www.google.com/maps/search/?api=1&query=" + quote(country_name)
                with ip_links[2]:
                    st.link_button("View country map", map_url)

        # Country is shown above with its flag; keep the remaining allocation fields in the table.
        other_fields = {
            key: value for key, value in rdap.items()
            if key not in ("Country (registry record)", "Registry country code")
        }
        if other_fields:
            st.dataframe(
                pd.DataFrame([{"Field": key, "Value": value} for key, value in other_fields.items()]),
                use_container_width=True, hide_index=True
            )
    else:
        st.info("No IP registration details were returned.")

    if routing:
        st.markdown("**Which network announces this IP? (ASN / routing)**")
        st.dataframe(
            pd.DataFrame([{"Field": key, "Value": value} for key, value in routing.items()]),
            use_container_width=True, hide_index=True
        )
    else:
        st.info("No network routing details were returned.")

    links = profile.get("asn_links", [])
    if links:
        st.markdown("**More network information**")
        cols = st.columns(min(2, len(links)))
        for index, link in enumerate(links):
            with cols[index % len(cols)]:
                st.link_button(link["name"], link["url"])
        st.caption("These pages cover the wider network, not necessarily this exact IP.")

    with st.expander("Where did this information come from?"):
        for source in profile.get("sources", []):
            st.markdown(f'- [{source["name"]}]({source["url"]}) — {source["description"]}')
        for note in profile.get("notes", []):
            st.caption("• " + note)

def explain_assessment(score, findings):
    label = score.get("label", "")
    if label == "Family catalogue results":
        return "This is a search of malware-family records. It lists samples associated with that family; it does not scan your computer or prove that a selected file is infected."
    if label == "Reported / suspicious":
        return "One or more sources returned a threat-related report. Review the evidence, dates and source details before making a decision."
    if label == "No match in queried sources":
        return "The sources checked did not return a matching record. This is not a guarantee that the IP, site or file is safe."
    if label == "Inconclusive — partial source coverage":
        return "Some sources responded, but others did not. There is not enough information for a dependable conclusion."
    if label in ("Insufficient data", "Unclassified"):
        return "GTR could not obtain enough reliable information to assess this indicator."
    return "Treat this as an initial research result, not a final security verdict."

def _format_utc_timestamp(value):
    if not isinstance(value, (int, float)):
        return "Not supplied"
    try:
        return datetime.fromtimestamp(value, timezone.utc).strftime("%d %b %Y, %H:%M UTC")
    except (OverflowError, OSError, ValueError):
        return "Not supplied"


def show_file_intelligence_report(result):
    """Render provider-backed file identity, analysis and timeline details."""
    findings = result.get("findings", [])
    mb_metadata = next(
        (item.get("metadata") for item in findings
         if item.get("Source") == "MalwareBazaar" and item.get("metadata")),
        None
    )
    vt_metadata = next(
        (item.get("metadata") for item in findings
         if item.get("Source") == "VirusTotal" and item.get("metadata")),
        None
    )
    hashes = result.get("file_hashes", {})
    if not mb_metadata and not vt_metadata and not hashes:
        return

    st.markdown("### File intelligence report")
    st.caption("Only metadata returned by the connected sources is shown. Missing fields are not guessed.")

    # Display a source-derived name only when a provider actually supplies one.
    aliases = []
    meaningful_name = None
    if vt_metadata:
        meaningful_name = vt_metadata.get("meaningful_name")
        aliases = vt_metadata.get("names") or []
    catalogue_name = mb_metadata.get("catalogue_filename") if mb_metadata else None

    vt_sha256 = str(vt_metadata.get("sha256") or "").lower() if vt_metadata else ""
    meaningful_text = str(meaningful_name or "").strip()
    meaningful_stem = meaningful_text.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].rsplit(".", 1)[0].lower()
    hash_derived_name = bool(vt_sha256 and meaningful_stem == vt_sha256)

    if meaningful_name and hash_derived_name:
        st.markdown(f"**VirusTotal catalogue label:** `{meaningful_name}`")
        st.caption("This name is derived from the file hash; it is not an independently supplied original filename.")
    elif meaningful_name:
        st.markdown(f"**Meaningful filename (VirusTotal):** `{meaningful_name}`")
    if aliases:
        with st.expander(f"Names associated with this hash ({len(aliases)})", expanded=True):
            for name in aliases:
                st.write("• " + name)
    if catalogue_name and catalogue_name != "Not supplied":
        st.markdown(f"**MalwareBazaar catalogue filename:** `{catalogue_name}`")
        st.caption(mb_metadata.get("filename_note", "Filename supplied by MalwareBazaar."))
    elif not meaningful_name and not aliases:
        st.info("No original/meaningful filename was supplied by the configured sources. A hash is an identifier, not a filename.")

    family_names = []
    if mb_metadata and mb_metadata.get("malware_family"):
        family_names.append("MalwareBazaar: " + str(mb_metadata["malware_family"]))
    if vt_metadata:
        for item in vt_metadata.get("sandbox_families", []):
            family_names.append(f"{item.get('Sandbox', 'Sandbox')}: {item.get('Family')}")
    if family_names:
        st.markdown("**Malware family / sandbox labels**")
        for family in dict.fromkeys(family_names):
            st.write("• " + family)

    hash_rows = []
    all_hashes = dict(hashes)
    if mb_metadata:
        for key in ("md5", "sha1", "sha256"):
            if mb_metadata.get(key):
                all_hashes.setdefault(key.upper().replace("SHA1", "SHA-1").replace("SHA256", "SHA-256"), mb_metadata[key])
    if vt_metadata:
        for key in ("md5", "sha1", "sha256"):
            if vt_metadata.get(key):
                all_hashes.setdefault(key.upper().replace("SHA1", "SHA-1").replace("SHA256", "SHA-256"), vt_metadata[key])
    for algorithm, value in all_hashes.items():
        hash_rows.append({"Hash type": algorithm, "Value": value})
    if hash_rows:
        st.markdown("**File hashes**")
        st.dataframe(pd.DataFrame(hash_rows), use_container_width=True, hide_index=True)

    st.markdown("**Technical details**")
    technical = {}
    if mb_metadata:
        mapping = {
            "File size (bytes)": "file_size",
            "MIME type": "file_type_mime",
            "File format": "file_format",
            "Architecture": "file_architecture",
            "Magika type": "magika",
            "TrID identification": "trid",
            "File type": "file_type",
        }
        for label, key in mapping.items():
            value = mb_metadata.get(key)
            if value not in (None, "", []):
                technical[label] = value
        if mb_metadata.get("tags"):
            technical["MalwareBazaar tags"] = ", ".join(map(str, mb_metadata["tags"]))
    if vt_metadata:
        for label, key in (
            ("File size (bytes)", "size"),
            ("VirusTotal type description", "type_description"),
            ("VirusTotal type tag", "type_tag"),
            ("File signature / magic", "magic"),
        ):
            value = vt_metadata.get(key)
            if value not in (None, "", []):
                technical.setdefault(label, value)
        if vt_metadata.get("tags"):
            technical["VirusTotal tags"] = ", ".join(map(str, vt_metadata["tags"][:30]))
        if vt_metadata.get("times_submitted") is not None:
            technical["VirusTotal submissions"] = vt_metadata["times_submitted"]
        if vt_metadata.get("reputation") is not None:
            technical["VirusTotal community reputation"] = vt_metadata["reputation"]
    if technical:
        st.dataframe(pd.DataFrame([{"Property": k, "Value": v} for k, v in technical.items()]),
                     use_container_width=True, hide_index=True)
    else:
        st.caption("No additional file properties were returned.")

    # Provider detection counts, explicitly not a probability or GTR risk score.
    if vt_metadata:
        stats = vt_metadata.get("last_analysis_stats") or {}
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(v for v in stats.values() if isinstance(v, (int, float)))
        st.markdown("**VirusTotal scan summary**")
        detection_pct = (malicious / total * 100) if total else 0
        d1, d2, d3, d4 = st.columns(4)
        with d1:
            metric("MALICIOUS", str(malicious), "Engines returned malicious")
        with d2:
            metric("SUSPICIOUS", str(suspicious), "Engines returned suspicious")
        with d3:
            metric("TOTAL RESULTS", str(total), "Engines with a result")
        with d4:
            metric("DETECTION RATIO", f"{detection_pct:.1f}%", f"{malicious} of {total} engines")
        st.caption("This is the proportion of reporting engines that flagged the sample in this VirusTotal report, not a probability of infection or a calibrated GTR risk score.")
        detections = vt_metadata.get("detections") or []
        if detections:
            st.markdown("**Engines reporting this file**")
            st.dataframe(pd.DataFrame(detections), use_container_width=True, hide_index=True)
        else:
            st.caption("No malicious/suspicious engine names were present in the returned VirusTotal report.")
        if vt_metadata.get("source_url"):
            st.link_button("Open VirusTotal file report", vt_metadata["source_url"])
    else:
        st.info("VirusTotal file enrichment is not available. Configure VIRUSTOTAL_API_KEY in Streamlit Secrets to retrieve vendor names, aliases, scan counts and sandbox labels.")

    timeline = []
    if mb_metadata:
        if mb_metadata.get("first_seen"):
            timeline.append({"Source": "MalwareBazaar", "Event": "First seen", "Time (UTC)": mb_metadata["first_seen"]})
        if mb_metadata.get("last_seen"):
            timeline.append({"Source": "MalwareBazaar", "Event": "Last seen", "Time (UTC)": mb_metadata["last_seen"]})
    if vt_metadata:
        for label, key in (
            ("First submitted", "first_submission_date"),
            ("Last submitted", "last_submission_date"),
            ("Last analysed", "last_analysis_date"),
        ):
            if vt_metadata.get(key):
                timeline.append({"Source": "VirusTotal", "Event": label, "Time (UTC)": _format_utc_timestamp(vt_metadata[key])})
    if timeline:
        st.markdown("**File intelligence timeline**")
        st.dataframe(pd.DataFrame(timeline), use_container_width=True, hide_index=True)

    source_links = []
    if mb_metadata and mb_metadata.get("source_url"):
        source_links.append(("MalwareBazaar sample record", mb_metadata["source_url"]))
    if vt_metadata and vt_metadata.get("source_url"):
        source_links.append(("VirusTotal file report", vt_metadata["source_url"]))
    if source_links:
        st.markdown("**Original source records**")
        for label, url in source_links:
            st.markdown(f"- [{label}]({url})")



def show_website_behaviour_check(result):
    """Let a user explicitly submit and retrieve a remote website behaviour scan."""
    if result.get("type") != "url":
        return
    scan_settings = st.secrets.get("urlscan", {})
    st.markdown("### Look inside this website")
    st.write(
        "A website can look convincing even when its address has no previous threat reports. "
        "This optional check opens the link in a separate analysis service and reports what the page loads and where it connects."
    )
    if not urlscan_configured(scan_settings):
        st.info(
            "Website behaviour analysis is not connected yet. The GTR owner needs to add a urlscan.io API key "
            "in Streamlit Secrets before this check can be used."
        )
        return

    st.warning(
        "Privacy notice: this sends the link to urlscan.io, where a remote browser visits it. "
        "GTR requests an UNLISTED scan, not a public scan. Unlisted is not private: anyone with the result link "
        "may be able to view the report. Do not submit links containing passwords, OTPs, reset codes, private "
        "documents or personal information. Only scan links you are authorised to check."
    )
    consent = st.checkbox(
        "I understand that the link will be opened by urlscan.io and its report may be visible to anyone with the report link.",
        key="urlscan_consumer_consent",
    )
    indicator = str(result.get("indicator", "")).strip()
    previous = st.session_state.urlscan_submissions.get(indicator)

    if not previous:
        if st.button(
            "Analyse how this website behaves",
            type="primary",
            disabled=not consent,
            use_container_width=True,
            key="urlscan_consumer_submit",
        ):
            with st.spinner("Sending the link to the website analysis service..."):
                submission = submit_unlisted_scan(indicator, scan_settings)
                if submission.get("ok"):
                    st.session_state.urlscan_submissions[indicator] = submission
                    previous = submission
                    st.success("Website scan requested. The report may take 30 seconds or longer to become available.")
                else:
                    st.error(submission.get("message", "The website scan could not be submitted."))

    if not previous:
        return

    if previous.get("result_url"):
        st.link_button("Open full website analysis report", previous["result_url"])

    if not previous.get("summary"):
        st.caption("The report is not retrieved automatically. Use the button below when the scan has had time to finish.")
        if st.button(
            "Retrieve website behaviour report",
            type="primary",
            use_container_width=True,
            key="urlscan_consumer_retrieve",
        ):
            result_fetcher = getattr(gtr_enhancements_module, "fetch_urlscan_result", None)
            if not callable(result_fetcher):
                st.warning("The website-analysis report service is still updating. Please refresh GTR and try again.")
            else:
                with st.spinner("Retrieving the website behaviour report..."):
                    retrieved = result_fetcher(previous.get("scan_id"), scan_settings)
                if retrieved.get("ok"):
                    previous["summary"] = retrieved["summary"]
                    st.session_state.urlscan_submissions[indicator] = previous
                    st.success("Website behaviour report received.")
                else:
                    st.info(retrieved.get("message", "The report is not ready yet."))

    summary = previous.get("summary")
    if not isinstance(summary, dict):
        return

    st.markdown("#### What the remote browser observed")
    categories = [str(x).lower() for x in summary.get("categories", [])]
    if summary.get("malicious") is True or any(
        word in category for category in categories for word in ("phishing", "malware", "credential", "scam")
    ):
        st.error(
            "The sandbox returned a threat-related warning. Avoid entering passwords, OTPs or payment details. "
            "Do not continue to the website unless you have independently verified it."
        )
    elif summary.get("verdict_score") is not None and summary["verdict_score"] > 0:
        st.warning(
            "The sandbox returned a positive suspicious-activity score. This is an automated signal, not proof by itself. "
            "Treat the site cautiously and verify it through the organisation's official app or website."
        )
    elif categories:
        st.warning("The sandbox attached these categories: " + ", ".join(summary.get("categories", [])))
    else:
        st.info(
            "The sandbox did not return a phishing or malware category for this page. "
            "That does not prove the site is safe or that it cannot change later."
        )

    if summary.get("verdict_score") is not None:
        st.metric(
            "urlscan assessment score",
            f"{summary['verdict_score']} / 100",
            help="urlscan's documented scale ranges from -100 (more legitimate signals) to +100 (more malicious signals). This score is one automated signal, not a guarantee.",
        )

    left, right = st.columns(2)
    with left:
        st.markdown("**Website details**")
        st.write("Page title: " + str(summary.get("title") or "Not provided"))
        st.write("Website reached: " + str(summary.get("final_domain") or "Not identified"))
        st.write("Web server response: " + str(summary.get("http_status") or "Not provided"))
        st.write("Primary server address: " + str(summary.get("primary_ip") or "Not provided"))
        st.write("Country reported: " + str(summary.get("country") or "Not provided"))
        st.write("Page redirected: " + ("Yes" if summary.get("redirected") else "No / not reported"))
        if summary.get("redirect_domains"):
            st.write("Redirect destinations: " + ", ".join(summary["redirect_domains"]))
    with right:
        st.markdown("**What the page connected to**")
        st.write("Network requests observed: " + str(summary.get("request_count") if summary.get("request_count") is not None else "Not provided"))
        st.write("Files downloaded by page: " + str(summary.get("download_count") if summary.get("download_count") is not None else "Not provided"))
        if summary.get("contacted_domains"):
            st.write("Other domains contacted:")
            st.write(", ".join(summary["contacted_domains"]))
        if summary.get("contacted_ips"):
            st.write("IP addresses contacted:")
            st.write(", ".join(summary["contacted_ips"]))

    if summary.get("brand_detections"):
        st.warning(
            "The sandbox detected references to these brands: "
            + ", ".join(summary["brand_detections"])
            + ". Brand detection is not proof of impersonation, but check that the website really belongs to the organisation."
        )
    if summary.get("sensitive_fields_detected"):
        st.warning(
            "The page contains fields commonly used for passwords, OTPs, PINs or payment details. "
            "Legitimate sign-in pages can also contain these fields. Only enter details after verifying the website independently."
        )
    st.caption(
        "This describes one remote-browser visit at one point in time. Website content can change, "
        "and the scan may not see every behaviour or every visitor's experience."
    )


def show_investigation_result(simple_view=False, include_dark_web=True):
    if not st.session_state.last:
        return
    result, score = st.session_state.last

    if include_dark_web:
        dark_web_context = (
            "For file checks, GTR assesses the filename and returned public provider metadata only. "
            "The file contents are not searched on dark-web services."
            if result.get("type") in ("file", "hash") else
            "This assessment uses the submitted indicator and returned provider fields only. It is not a live dark-web search."
        )
        render_dark_web_alert(assess_dark_web_record(result), dark_web_context)

    if simple_view:
        st.markdown("### Your result")
        label = score.get("label", "Insufficient data")
        amtso_test_page = (
            result.get("type") in ("url", "domain")
            and is_amtso_phishing_test_page(result.get("indicator", ""))
        )
        google_safebrowsing_test_page = (
            result.get("type") == "url"
            and is_google_safe_browsing_test_page(result.get("indicator", ""))
        )
        controlled_test_page = amtso_test_page or google_safebrowsing_test_page
        if amtso_test_page:
            st.info("This is an official phishing-test page, not a real phishing website.")
            st.write(
                "AMTSO says this page contains no malicious content. It is designed to be blocked by compatible "
                "antivirus products so people can test their anti-phishing protection. GTR checks threat-information "
                "databases; it does not act as a browser blocker. The sources checked returned no matching threat report."
            )
            st.link_button(
                "Why AMTSO provides this test",
                "https://www.amtso.org/feature-settings-check-phishing-page/",
            )
            st.caption("This result does not demonstrate that GTR can block live phishing websites.")
        elif google_safebrowsing_test_page:
            st.info("This is Google's official Safe Browsing phishing-test page, not a live phishing website.")
            st.write(
                "This controlled URL is published for testing Safe Browsing detections. Security scanners may "
                "deliberately flag it so developers can verify that phishing protection is working. A VirusTotal "
                "match on this test URL is expected test behaviour; it is not evidence of a real phishing campaign. "
                "GTR does not block pages in your browser."
            )
            st.link_button(
                "Google Safe Browsing documentation",
                "https://developers.google.com/safe-browsing/reference",
            )
            st.caption(
                "The original provider findings are retained below in View technical details. "
                "This special explanation applies only to Google's exact published test URL."
            )
        elif label == "Reported / suspicious":
            st.error("Warning: one or more security sources have reported this item.")
            st.write("Avoid opening the link or file. Do not enter passwords, OTPs or payment details. Check with the organisation through its official app or website.")
        elif label == "No match in queried sources":
            st.info("No matching threat reports were returned by the sources GTR checked.")
            st.write("This is not a safety certificate. GTR checks known reports; it does not test every part of the website or block it from opening. New, targeted or unreported scams may not appear in these sources.")
        elif label == "Known exploited vulnerability":
            st.error("Security warning: this software weakness is listed as actively exploited.")
            st.write("Check whether your software is affected and follow the vendor's official update guidance.")
        elif label == "No CISA KEV listing":
            st.info("No entry was found in the known-exploited list that GTR checked.")
            st.write("This does not prove that the software weakness is harmless or not being exploited.")
        elif label.startswith("Inconclusive"):
            st.warning("We could not complete all the checks.")
            st.write("Some information sources did not respond. Do not treat this as a clean result; try again later.")
        else:
            st.info("GTR could not find enough information to give a useful result.")
            st.write("A lack of information is not proof that something is safe.")
        st.caption("Checked: " + str(st.session_state.last_checked or "Time not recorded") + " UTC")
        if result.get("type") == "url" and not controlled_test_page:
            show_website_behaviour_check(result)
        with st.expander("View technical details"):
            show_investigation_result(simple_view=False, include_dark_web=False)
        return
    st.markdown('<div class="section-title">Your investigation</div>', unsafe_allow_html=True)
    findings_for_summary = result.get("findings", [])
    matched_sources = [
        item.get("Source", "Source")
        for item in findings_for_summary
        if item.get("Result") in ("Match", "Report found", "Known exploited")
    ]
    a, b, c = st.columns(3)
    with a:
        metric("INDICATOR TYPE", result["type"].upper(), result["indicator"])
    with b:
        metric("CURRENT ASSESSMENT", score["label"], score["confidence"])
    with c:
        if result["type"] == "malware_family":
            metric("CATALOGUE RESULTS", str(len(result.get("samples", []))), "Samples returned by MalwareBazaar")
        else:
            metric("MATCHING SOURCES", str(len(matched_sources)), ", ".join(matched_sources) if matched_sources else "No provider match returned")
    st.markdown(
        f'<div class="gtr-panel"><b>What this means</b><p class="gtr-muted">{explain_assessment(score, result["findings"])}</p>'
        f'<span class="gtr-muted">Checked: {st.session_state.last_checked or "Time not recorded"} (UTC)</span></div>',
        unsafe_allow_html=True
    )

    if score["label"] == "Reported / suspicious":
        st.error("THREAT REPORTED — one or more sources returned threat-related evidence. Review the source details below.")
    elif score["label"] == "Known exploited vulnerability":
        st.error("KNOWN EXPLOITED VULNERABILITY — CISA lists this CVE as exploited in the wild. Check whether your software and versions are affected and follow vendor remediation guidance.")
    elif score["label"] == "No CISA KEV listing":
        st.info("NO CISA KEV LISTING FOUND — an EPSS estimate may still be available. This does not prove that the vulnerability is not exploited.")
    elif score["label"] == "Family catalogue results":
        st.info("MALWARE FAMILY RECORDS FOUND — these are catalogue samples associated with the family name. This does not mean a file on your device is infected.")
    elif score["label"] == "No match in queried sources":
        st.success("NO REPORT FOUND IN THE QUERIED SOURCES — this is not a guarantee that the indicator is safe.")
    else:
        st.warning("INCONCLUSIVE — one or more checks were unavailable or there is not enough evidence.")
    if result["type"] == "file":
        st.markdown("#### File details")
        if result.get("file_name"):
            st.write(f"**File name:** {result['file_name']}")
        if result.get("file_size") is not None:
            st.write(f"**File size:** {result['file_size']:,} bytes")
        hashes = result.get("file_hashes", {})
        if hashes:
            st.dataframe(
                pd.DataFrame([{"Algorithm": key, "Hash": value} for key, value in hashes.items()]),
                use_container_width=True, hide_index=True
            )
    if result["type"] == "malware_family":
        st.markdown("#### Sample records returned")
        samples = result.get("samples", [])
        if samples:
            st.dataframe(pd.DataFrame(samples), use_container_width=True, hide_index=True)
        else:
            st.info("No sample records were returned for this family search.")

    if result["type"] in ("file", "hash"):
        show_file_intelligence_report(result)

    # Colour-coded source outcomes. Green means only that this provider
    # returned no report for this lookup; it is never a guarantee of safety.
    st.markdown("#### Evidence returned by each source")
    findings = result.get("findings", [])
    if findings:
        columns = st.columns(min(2, len(findings)))
        for index, finding in enumerate(findings):
            with columns[index % len(columns)]:
                with st.container(border=True):
                    st.markdown(f"**{finding.get('Source', 'Intelligence source')}**")
                    outcome = finding.get("Result", "Unknown")
                    details = finding.get("Details", "No details supplied.")
                    if result["type"] == "malware_family" and outcome == "Match":
                        st.info("FAMILY RECORDS FOUND")
                        st.write(details)
                    elif outcome == "Known exploited":
                        st.error("CISA KEV — KNOWN EXPLOITED")
                        st.write(details)
                        if finding.get("metadata", {}).get("required_action"):
                            st.caption("CISA required action: " + str(finding["metadata"]["required_action"]))
                    elif outcome == "Informational":
                        st.info("EXPLOIT PREDICTION / CONTEXT")
                        st.write(details)
                    elif outcome in ("Match", "Report found"):
                        st.error("THREAT REPORTED")
                        metadata = finding.get("metadata")
                        if finding.get("Source") == "MalwareBazaar" and metadata:
                            st.markdown(f"**Malware family:** {metadata['malware_family']}")
                            st.markdown(f"**File type:** {metadata['file_type']}")
                            st.markdown(f"**First seen:** {metadata['first_seen']}")
                            st.markdown(f"**Last seen:** {metadata.get('last_seen') or 'Not supplied'}")
                            st.markdown(f"**Filename recorded by MalwareBazaar:** `{metadata.get('catalogue_filename') or 'Not supplied'}`")
                            st.caption(metadata["filename_note"])
                            st.link_button("Open MalwareBazaar sample record", metadata["source_url"])
                        else:
                            st.write(details)
                    elif outcome in ("No match", "No reports"):
                        st.info("No matching report in this source")
                        st.write(details)
                    else:
                        st.warning("CHECK INCOMPLETE")
                        st.write(details)
        st.caption(
            "Green means this source returned no matching report for this query. "
            "It does not prove the indicator is safe or has never been involved in abuse."
        )
    else:
        st.info("No usable source response was returned.")
    for note in result["notes"]:
        st.caption("• " + note)

    if result["type"] in ("domain", "url"):
        st.markdown("#### Domain infrastructure context")
        try:
            context = fetch_domain_context(result.get("indicator", ""))
        except Exception:
            context = {"domain": None, "records": {}, "errors": ["DNS context could not be retrieved."]}
        if context.get("domain"):
            st.caption(f"Public DNS snapshot for {context['domain']} · Cloudflare DNS over HTTPS")
            record_columns = st.columns(3)
            visible_records = [(name, values) for name, values in (context.get("records") or {}).items() if values]
            for index, (record_type, values) in enumerate(visible_records):
                with record_columns[index % len(record_columns)]:
                    with st.container(border=True):
                        st.markdown(f"**{record_type} records**")
                        for value in values[:8]:
                            st.code(value, language=None)
            if not visible_records:
                st.info("No DNS answers were returned in this snapshot.")
            st.caption("DNS records are infrastructure context only; they do not indicate whether a domain is malicious.")
        else:
            st.info("No eligible public domain name was available for DNS enrichment.")
        for error in context.get("errors", [])[:6]:
            st.caption("DNS note: " + str(error))
        for note in context.get("notes", []):
            st.caption(note)

    if result["type"] == "cve":
        st.markdown("#### Vulnerability prioritisation")
        st.caption("CISA KEV is evidence of known exploitation. EPSS is a probability estimate; neither source tests whether your own systems are vulnerable.")

    export_payload = {
        "product": "Global Threat Radar",
        "report_generated_utc": datetime.now(timezone.utc).isoformat(),
        "last_checked_utc": st.session_state.last_checked,
        "indicator": result.get("indicator"),
        "indicator_type": result.get("type"),
        "assessment": score,
        "findings": result.get("findings", []),
        "notes": result.get("notes", []),
        "ip_profile": st.session_state.last_profile,
    }
    st.download_button(
        "Download this investigation (JSON)",
        data=json.dumps(export_payload, indent=2, ensure_ascii=False, default=str),
        file_name=f"gtr-{result.get('type', 'report')}-report.json",
        mime="application/json",
        key="download_current_report_json",
    )
    if st.button("Add indicator to session watchlist", key="add_current_to_watchlist"):
        indicator_key = (str(result.get("type")), str(result.get("indicator", "")).lower())
        existing = {
            (str(item.get("type")), str(item.get("indicator", "")).lower())
            for item in st.session_state.watchlist
        }
        if indicator_key not in existing:
            st.session_state.watchlist.append({
                "type": result.get("type"),
                "indicator": result.get("indicator"),
                "assessment": score.get("label"),
                "added_utc": datetime.now(timezone.utc).isoformat(),
            })
            st.success("Added to your session watchlist.")
        else:
            st.info("This indicator is already in your session watchlist.")

    if result["type"] == "ip":
        st.divider()
        if st.session_state.last_profile:
            show_ip_profile(st.session_state.last_profile)
        else:
            st.info("IP registration and routing details are not available.")
        show_historical_references(result["indicator"])
        st.divider()
        show_relationship_graph(result["indicator"], st.session_state.last_profile or {})

page = st.session_state.get("page", "Home")
if page == "Home":
    st.markdown('<style>section[data-testid="stSidebar"]{display:none!important;width:0!important;min-width:0!important;} .main .block-container{max-width:1660px!important;width:100%!important;padding-left:28px!important;padding-right:28px!important;}</style>', unsafe_allow_html=True)


HOME_SAFETY_TIPS = (
    {"icon": "🔐", "title": "Your OTP is yours alone", "detail": "Never share OTPs, UPI PINs or CVVs — not even with someone claiming to be your bank."},
    {"icon": "📲", "title": "Open the app. Not the link.", "detail": "Check bank, courier and government alerts in the official app you open yourself."},
    {"icon": "₹", "title": "A UPI PIN sends money", "detail": "You never enter your UPI PIN to receive a payment. Pause before approving a request."},
    {"icon": "💼", "title": "A job should not cost you", "detail": "Never pay a joining fee, recharge a task wallet or pay to unlock your earnings."},
    {"icon": "☎️", "title": "A familiar voice can be fake", "detail": "For an urgent money request, call the person back on their saved number."},
    {"icon": "📦", "title": "Parcel problem? Check directly.", "detail": "Track deliveries through the courier's official app or website — not an SMS link."},
    {"icon": "⬇️", "title": "Install apps from trusted stores", "detail": "Check the publisher and permissions. Avoid APKs sent by strangers."},
)


def scam_safety_ticker_html():
    """Render bold, readable quick-tip cards in a branded moving safety strip."""
    cards = "".join(
        '<article class="gtr-tip-card">'
        '<span class="gtr-tip-icon" aria-hidden="true">' + tip["icon"] + '</span>'
        '<span class="gtr-tip-copy"><strong>' + html_text(tip["title"]) + '</strong>'
        '<span>' + html_text(tip["detail"]) + '</span></span></article>'
        for tip in HOME_SAFETY_TIPS
    )
    return (
        '<style>'
        '.gtr-tip-shell{display:grid;grid-template-columns:218px minmax(0,1fr);'
        'width:100%;min-height:108px;overflow:hidden;margin:0 0 4px;'
        'border:2px solid #F2B735;border-radius:17px;'
        'background:linear-gradient(110deg,#061E3A 0%,#0A3151 65%,#073C49 100%);'
        'box-shadow:0 9px 22px rgba(5,29,48,.18);}'
        '.gtr-tip-brand{display:flex;align-items:center;gap:12px;padding:13px 15px;'
        'background:linear-gradient(135deg,#FFD968 0%,#FFB51E 58%,#F28A21 100%);'
        'color:#102B47;border-right:3px solid #FFF0B5;}'
        '.gtr-tip-brand-icon{font-size:36px;line-height:1;filter:drop-shadow(0 2px 1px rgba(0,0,0,.12));}'
        '.gtr-tip-brand-title{font-size:23px;font-weight:1000;line-height:.98;letter-spacing:-.5px;}'
        '.gtr-tip-brand-sub{display:inline-block;margin-top:7px;padding:4px 7px;'
        'border-radius:20px;background:#102B47;color:#FFFFFF;font-size:9px;'
        'font-weight:950;letter-spacing:1px;white-space:nowrap;}'
        '.gtr-tip-viewport{min-width:0;overflow:hidden;display:flex;align-items:stretch;}'
        '.gtr-tip-track{display:flex;width:max-content;animation:gtrTipsMove 58s linear infinite;will-change:transform;}'
        '.gtr-tip-group{display:flex;align-items:stretch;flex:0 0 auto;white-space:normal;}'
        '.gtr-tip-card{box-sizing:border-box;display:flex;align-items:center;gap:12px;'
        'width:300px;min-height:104px;padding:13px 17px;border-right:1px solid rgba(202,232,244,.25);}'
        '.gtr-tip-icon{flex:0 0 44px;width:44px;height:44px;display:flex;align-items:center;'
        'justify-content:center;border:2px solid rgba(255,255,255,.86);border-radius:14px;'
        'background:linear-gradient(145deg,#147DB3,#07517C);color:#FFFFFF;'
        'font-size:24px;font-weight:950;box-shadow:0 4px 12px rgba(0,0,0,.20);}'
        '.gtr-tip-copy{display:flex;flex-direction:column;align-items:flex-start;gap:7px;min-width:0;max-width:100%;}'
        '.gtr-tip-card .gtr-tip-copy strong{display:inline-block!important;align-self:flex-start;'
        'width:fit-content;max-width:100%;box-sizing:border-box;padding:5px 8px;'
        'border:1px solid #FFF0B3;border-radius:7px;'
        'background:linear-gradient(105deg,#FFD96A 0%,#FFC13B 58%,#FFAB29 100%)!important;'
        'color:#102B47!important;-webkit-text-fill-color:#102B47!important;'
        'font-size:14px!important;font-weight:1000!important;line-height:1.2!important;'
        'letter-spacing:-.1px;text-shadow:none!important;white-space:normal!important;'
        'overflow-wrap:anywhere;box-shadow:0 2px 6px rgba(0,0,0,.16);}'
        '.gtr-tip-card .gtr-tip-copy span{display:block!important;color:#FFFFFF!important;'
        '-webkit-text-fill-color:#FFFFFF!important;font-size:12px!important;font-weight:650!important;'
        'line-height:1.4!important;text-shadow:0 1px 2px rgba(0,0,0,.22)!important;}'
        '.gtr-tip-card{background:linear-gradient(110deg,rgba(7,38,67,.15),rgba(17,67,91,.12));}'
        '.gtr-tip-shell .gtr-tip-track .gtr-tip-card strong{color:#102B47!important;-webkit-text-fill-color:#102B47!important;}'
        '.gtr-tip-shell .gtr-tip-track .gtr-tip-card .gtr-tip-copy>span{color:#FFFFFF!important;-webkit-text-fill-color:#FFFFFF!important;}'
        '.gtr-tip-shell:hover .gtr-tip-track,.gtr-tip-shell:focus-within .gtr-tip-track{animation-play-state:paused;}'
        '@keyframes gtrTipsMove{0%{transform:translateX(0)}100%{transform:translateX(-50%)}}'
        '@media(max-width:900px){'
        '.gtr-tip-shell{grid-template-columns:160px minmax(0,1fr);min-height:98px;}'
        '.gtr-tip-brand{padding:10px;gap:8px;}'
        '.gtr-tip-brand-icon{font-size:28px;}'
        '.gtr-tip-brand-title{font-size:19px;}'
        '.gtr-tip-card{width:270px;min-height:94px;padding:10px 12px;}'
        '.gtr-tip-card .gtr-tip-copy strong{font-size:13px!important;padding:5px 7px;}'
        '.gtr-tip-card .gtr-tip-copy span{font-size:11px!important;}'
        '}'
        '@media(max-width:560px){'
        '.gtr-tip-shell{grid-template-columns:1fr;}'
        '.gtr-tip-brand{min-height:53px;border-right:0;border-bottom:2px solid #FFF0B5;justify-content:center;}'
        '.gtr-tip-brand-title{font-size:19px;line-height:1;}'
        '.gtr-tip-brand-sub{margin-top:0;margin-left:7px;}'
        '.gtr-tip-card{width:265px;min-height:88px;}'
        '}'
        '@media(prefers-reduced-motion:reduce){.gtr-tip-viewport{overflow-x:auto}.gtr-tip-track{animation:none}}'
        '</style>'
        '<section class="gtr-tip-shell" aria-label="Quick tips for safer digital living">'
        '<div class="gtr-tip-brand"><span class="gtr-tip-brand-icon" aria-hidden="true">💡</span>'
        '<span><span class="gtr-tip-brand-title">QUICK<br> TIPS</span>'
        '<span class="gtr-tip-brand-sub">STAY SAFE ONLINE</span></span></div>'
        '<div class="gtr-tip-viewport"><div class="gtr-tip-track">'
        '<div class="gtr-tip-group">' + cards + '</div>'
        '<div class="gtr-tip-group" aria-hidden="true">' + cards + '</div>'
        '</div></div></section>'
    )

@st.fragment(run_every="5m")
def render_home_scam_news_ticker():
    """Refresh the homepage scam headline ticker every five minutes for active sessions."""
    news_snapshot = get_scam_news_snapshot()
    ticker_left, ticker_action = st.columns([5, 1], gap="small", vertical_alignment="center")
    with ticker_left:
        st.markdown(
            '<div style="font-size:13px;font-weight:950;letter-spacing:2px;color:#C76A13;margin:9px 0 10px;">'
            '● LATEST SAFETY UPDATES · OFFICIAL SOURCES</div>',
            unsafe_allow_html=True,
        )
        st.markdown(scam_news_ticker_html(news_snapshot), unsafe_allow_html=True)
        st.markdown(
            '<div style="font-size:14px;font-weight:950;letter-spacing:1.7px;color:#C76A13;margin:14px 0 9px;">'
            '● QUICK TIPS FOR A SAFER DIGITAL LIFE</div>',
            unsafe_allow_html=True,
        )
        st.markdown(scam_safety_ticker_html(), unsafe_allow_html=True)
    with ticker_action:
        st.button(
            "View scam news →",
            on_click=navigate_to,
            args=("Scam News & Global Fraud",),
            use_container_width=True,
            key="home_scam_news_button",
        )


@st.fragment(run_every="5m")
def render_latest_scam_news_feed():
    """Refresh official scam headlines every five minutes while this page is open."""
    news_snapshot = get_scam_news_snapshot()
    articles = news_snapshot.get("articles", [])
    if news_snapshot.get("all_sources_unavailable"):
        st.warning(
            "The live feeds could not be refreshed just now. Previously curated official advisories "
            "are still shown below; try Refresh headlines again later."
        )
    if not articles:
        st.info(
            "No matching scam or fraud headlines were returned by this refresh. "
            "This does not mean there are no active scams."
        )
    else:
        st.caption(
            f"{len(articles)} relevant headlines retrieved · "
            f"Last refresh: {news_snapshot.get('fetched_at', '')[:19].replace('T', ' ')} UTC"
        )
        with st.container(height=700, border=True):
            for index, article in enumerate(articles):
                with st.container(border=True):
                    headline_col, topic_col = st.columns([4, 1], vertical_alignment="center")
                    with headline_col:
                        st.markdown("**" + html_text(article["title"]) + "**")
                        st.caption(
                            html_text(article["source"]) + " · "
                            + html_text(article["region"]) + " · "
                            + html_text(article["date_label"])
                        )
                    with topic_col:
                        st.markdown(
                            '<div style="text-align:right;font-size:10px;font-weight:850;letter-spacing:.7px;'
                            'color:#F0B56C;">' + html_text(article["topic"]) + "</div>",
                            unsafe_allow_html=True,
                        )
                    if article.get("summary"):
                        st.write(article["summary"])
                    st.link_button("Read official update ↗", article["url"], use_container_width=False)
                if index < len(articles) - 1:
                    st.markdown("<div style='height:4px'></div>", unsafe_allow_html=True)


def render_country_news_feed():
    """Show official fraud/scam headlines filtered by the country they concern."""
    snapshot = get_scam_news_snapshot()
    articles = snapshot.get("articles", [])
    country_articles = []
    for article in articles:
        region = str(article.get("region", "")).strip()
        if not region or region.lower().startswith("global"):
            continue
        country = region.split("/", 1)[0].strip()
        if country:
            item = dict(article)
            item["country_label"] = country
            country_articles.append(item)

    countries = sorted({item["country_label"] for item in country_articles})
    if not country_articles:
        st.info("Country-specific official headlines are not available in this refresh. Please try again later.")
        return

    selected_country = st.selectbox(
        "Choose a country",
        ["All countries"] + countries,
        key="gtr_country_news_filter",
    )
    visible = (
        country_articles if selected_country == "All countries"
        else [item for item in country_articles if item["country_label"] == selected_country]
    )
    st.caption(f"{len(visible)} country-specific official updates available in this view.")
    for start in range(0, min(len(visible), 12), 2):
        cols = st.columns(2, gap="medium")
        for col, item in zip(cols, visible[start:start + 2]):
            with col:
                with st.container(border=True):
                    st.markdown("**" + html_text(item["title"]) + "**")
                    st.caption(
                        html_text(item["country_label"]) + " · "
                        + html_text(item.get("source", "")) + " · "
                        + html_text(item.get("date_label", ""))
                    )
                    st.write(item.get("summary") or "Open the official source for details.")
                    st.link_button("Read official country update ↗", item["url"], use_container_width=True)


# Consumer-first navigation: everyday tasks first; specialist tools are grouped separately.
with st.sidebar:
    show_brand_lockup(size=48, compact=True)
    st.caption("Signed in as")
    st.write(google_email)
    membership_label = (
        "Owner · unlimited checks" if owner_unlimited
        else f"GTR {subscription_plan.title()} subscriber" if subscription_plan
        else "GTR Free"
    )
    st.caption("Membership: " + membership_label)
    st.button("Sign out", on_click=st.logout, use_container_width=True)
    st.divider()
    st.caption("DASHBOARD")
    st.button(
        "⌂  Home — all tools",
        on_click=navigate_to,
        args=("Home",),
        use_container_width=True,
        key="sidebar_home_dashboard",
    )
    st.button(
        "🕸  My Dark Web / Deep Web Exposure",
        on_click=navigate_to,
        args=("My Dark Web / Deep Web Exposure",),
        use_container_width=True,
        key="sidebar_darkweb_personal_exposure",
    )
    page = st.session_state.get("page", "Home")
    valid_pages = {
        "Home", "Check a link", "Check a message", "Check a file",
        "Report fraud & get help", "My checks", "Investigation history",
        "Plans & billing", "More tools", "Investigate IOC", "Session watchlist",
        "Intelligence sources", "Scam News & Global Fraud", "Dark Web Watch", "Personal Data Leak Check",
        "My Dark Web / Deep Web Exposure", "Privacy & safe use", "About GTR",
        "Owner Control Centre",
    }
    if page not in valid_pages or (page == "Owner Control Centre" and access_role != "owner"):
        page = "Home"
        st.session_state["page"] = "Home"

if page == "My checks":
    page = "Investigation history"
    st.session_state["page"] = page
    st.caption("Simple guidance for everyday online safety.")

if page == "More tools":
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-more-tools-hero{
          position:relative;isolation:isolate;display:flex;align-items:center;gap:18px;
          overflow:hidden;margin:0 0 12px;padding:19px 23px;
          border:1px solid #174B70;border-left:6px solid #F29A2E;border-radius:18px;
          background:radial-gradient(circle at 92% 20%,rgba(0,188,234,.23),transparent 26%),
          linear-gradient(112deg,#061D39 0%,#0B3158 58%,#073C56 100%);
          box-shadow:0 10px 25px rgba(10,39,65,.14);color:#FFFFFF;
        }
        .gtr-more-tools-icon{flex:0 0 55px;width:55px;height:55px;display:flex;align-items:center;justify-content:center;
          border-radius:16px;background:linear-gradient(145deg,#FFD56A,#F29A2E);font-size:29px;
          box-shadow:0 5px 13px rgba(0,0,0,.18);}
        .gtr-more-tools-kicker{color:#FFD178;font-size:10px;font-weight:950;letter-spacing:1.8px;margin-bottom:4px;}
        .gtr-more-tools-title{color:#FFFFFF;font-size:25px;font-weight:950;line-height:1.12;}
        .gtr-more-tools-title span{color:#FFD05B;}
        .gtr-more-tools-copy{margin-top:5px;color:#E4F0F8;font-size:13px;line-height:1.45;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-more-tools-marker){
          margin:0 0 12px;padding:13px 16px!important;border:1px solid #D7E4EB!important;
          border-top:3px solid #F0A333!important;border-radius:15px!important;
          background:linear-gradient(145deg,#FFFFFF,#F4F8FB)!important;
          box-shadow:0 7px 18px rgba(20,51,74,.07)!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-more-tools-marker) label{
          color:#23465E!important;font-weight:850!important;font-size:13px!important;}
        </style>
        <section class="gtr-more-tools-hero">
          <div class="gtr-more-tools-icon" aria-hidden="true">🧰</div>
          <div><div class="gtr-more-tools-kicker">GTR / EXPLORE MORE</div>
          <div class="gtr-more-tools-title">More <span>tools.</span> More ways to investigate.</div>
          <div class="gtr-more-tools-copy">Choose an advanced GTR feature. Clear guidance, useful evidence and practical next steps.</div></div>
        </section>
        """),
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-more-tools-marker"></div>', unsafe_allow_html=True)
        st.markdown("**Choose a GTR tool**")
        tool_choice = st.selectbox(
            "Select the tool you want to open",
            ["Advanced investigation", "Personal Data Leak Check", "My Dark Web / Deep Web Exposure", "Dark Web Watch", "Saved indicators", "Information sources", "Report fraud & get help", "About GTR", "Privacy & safe use"],
            key="more_tools_choice",
            label_visibility="collapsed",
        )
    page = {
        "Advanced investigation": "Investigate IOC",
        "Personal Data Leak Check": "Personal Data Leak Check",
        "My Dark Web / Deep Web Exposure": "My Dark Web / Deep Web Exposure",
        "Dark Web Watch": "Dark Web Watch",
        "Saved indicators": "Session watchlist",
        "Information sources": "Intelligence sources",
        "Report fraud & get help": "Report fraud & get help",
        "About GTR": "About GTR",
        "Privacy & safe use": "Privacy & safe use",
    }[tool_choice]
    navigate_to(page)

# Keep the resolved page in the navigation state and expose the same controls everywhere.
if page != st.session_state.get("page", "Home"):
    st.session_state["page"] = page

page_history = list(st.session_state.get("gtr_page_history", []))
can_go_back = bool(page_history) or page != "Home"

st.markdown(
    textwrap.dedent("""\
    <style>
    .gtr-page-toolbar{margin:0 0 12px;padding:5px 0 9px;border-bottom:1px solid #DCE5EB;}
    .gtr-page-toolbar-label{display:flex;align-items:center;min-height:40px;color:#577083;
      font-size:10px;font-weight:950;letter-spacing:1.6px;text-transform:uppercase;}
    /* Streamlit sometimes displays the Material Symbols ligature as its raw text name. */
    button[data-testid="stSidebarCollapseButton"] [data-testid="stIconMaterial"],
    button[data-testid="collapsedControl"] [data-testid="stIconMaterial"]{
      display:inline-flex!important;align-items:center!important;justify-content:center!important;
      font-size:0!important;line-height:1!important;width:26px!important;height:26px!important;
      overflow:hidden!important;
    }
    button[data-testid="stSidebarCollapseButton"] [data-testid="stIconMaterial"]:after{
      content:"‹";font-family:Arial,sans-serif;font-size:28px;font-weight:700;line-height:1;color:#173D5A;
    }
    button[data-testid="collapsedControl"] [data-testid="stIconMaterial"]:after{
      content:"›";font-family:Arial,sans-serif;font-size:28px;font-weight:700;line-height:1;color:#173D5A;
    }
    button[data-testid="stSidebarCollapseButton"],button[data-testid="collapsedControl"]{
      min-width:38px!important;min-height:38px!important;border-radius:10px!important;
    }
    @media(max-width:700px){.gtr-page-toolbar{padding-bottom:7px;}.gtr-page-toolbar-label{display:none;}}
    </style>
    """),
    unsafe_allow_html=True,
)
with st.container():
    back_col, keyboard_col, label_col = st.columns([1.05, 1.55, 6.4], gap="small")
    with back_col:
        st.button(
            "←  Back",
            key="gtr_global_back_button",
            on_click=navigate_back,
            disabled=not can_go_back,
            use_container_width=True,
        )
    with keyboard_col:
        if st.button(
            "⌨  Keyboard help",
            key="gtr_keyboard_help_toggle",
            use_container_width=True,
        ):
            st.session_state["gtr_keyboard_help_open"] = not st.session_state.get("gtr_keyboard_help_open", False)
    with label_col:
        st.markdown(
            '<div class="gtr-page-toolbar-label">GTR  /  ' + html_text(page) + '</div>',
            unsafe_allow_html=True,
        )

if st.session_state.get("gtr_keyboard_help_open", False):
    with st.container(border=True):
        st.markdown("**Keyboard navigation**")
        st.write("Use **Tab** to move between buttons, links and form fields. Use **Shift + Tab** to move backwards. Press **Enter** or **Space** to activate the focused button or checkbox. Standard browser shortcuts remain controlled by your browser.")

if page == "Home":
    st.markdown(
        '<style>'
        'section[data-testid="stSidebar"]{display:none!important;width:0!important;min-width:0!important;}'
        'div[data-testid="stMainBlockContainer"],.main .block-container{'
        'max-width:1760px!important;width:100%!important;box-sizing:border-box!important;min-width:0!important;'
        'margin-left:auto!important;margin-right:auto!important;'
        'padding:12px 18px 26px!important;}'
        '</style>',
        unsafe_allow_html=True,
    )

    display_name = str(getattr(st.user, "name", "") or google_email.split("@")[0]).strip()
    initials = "".join(part[:1] for part in display_name.split()[:2]).upper() or "G"

    top_left, top_ribbon, top_account = st.columns([3.2, 2.0, 2.5], gap="medium", vertical_alignment="center")
    with top_left:
        show_brand_lockup(size=86)
    with top_ribbon:
        st.markdown(
            """<div class="gtr-home-ribbon"><svg viewBox="0 0 540 82" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Indian tricolour ribbon">
            <path d="M0 48 C100 2 182 76 290 28 S435 4 540 18" fill="none" stroke="#F28A25" stroke-width="13" stroke-linecap="round"/>
            <path d="M0 60 C100 14 182 88 290 40 S435 16 540 30" fill="none" stroke="#FFFFFF" stroke-width="10" stroke-linecap="round"/>
            <path d="M0 72 C100 26 182 100 290 52 S435 28 540 42" fill="none" stroke="#25834C" stroke-width="9" stroke-linecap="round"/>
            </svg></div>""",
            unsafe_allow_html=True,
        )
    with top_account:
        account_info, account_action = st.columns([2.4, 1.25], gap="small", vertical_alignment="center")
        with account_info:
            st.markdown(
                f'<div class="gtr-home-account"><div class="gtr-home-account-avatar">{html_text(initials)}</div>'
                f'<div class="gtr-home-account-copy"><strong>{html_text(display_name)}</strong>'
                f'<span>{html_text(google_email)}</span></div></div>',
                unsafe_allow_html=True,
            )
        with account_action:
            st.button("Sign out", on_click=st.logout, use_container_width=True, key="home_header_signout")

    st.markdown(
        """<div class="gtr-home-hero">
        <div><div class="gtr-home-headline">Your Everyday
        <span class="saffron">Digital Safety</span> Companion.</div>
        <div class="gtr-home-subtitle">Simple ways to check messages, links and files before you take action. No technical knowledge needed.</div></div>
        <div class="gtr-home-trust"><span>Friendly</span><span class="dot-saffron">●</span>
        <span>Simple</span><span class="dot-green">●</span><span>For Everyone</span></div>
        </div>""",
        unsafe_allow_html=True,
    )

    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-home-welcome{
            position:relative;isolation:isolate;display:grid;
            grid-template-columns:245px minmax(0,1fr) 220px;
            align-items:center;gap:24px;overflow:hidden;
            min-height:238px;margin:14px 0 18px;padding:23px 30px;
            border:1px solid rgba(113,211,228,.32);border-radius:22px;
            background:
              radial-gradient(ellipse at 96% 40%,rgba(0,181,224,.30),transparent 28%),
              radial-gradient(ellipse at 3% 92%,rgba(246,137,29,.30),transparent 26%),
              linear-gradient(112deg,#061D39 0%,#082C53 53%,#063C59 100%);
            box-shadow:0 14px 34px rgba(4,27,54,.26),inset 0 1px 0 rgba(255,255,255,.12);
        }
        .gtr-home-welcome:before{
            content:"";position:absolute;z-index:-1;inset:0;pointer-events:none;
            background:linear-gradient(90deg,rgba(255,255,255,.025),transparent 42%,rgba(44,220,237,.045));
        }
        .gtr-home-welcome:after{
            content:"";position:absolute;z-index:-1;right:190px;bottom:-108px;width:460px;height:145px;
            border-top:3px solid rgba(46,218,131,.70);border-radius:50%;transform:rotate(-7deg);
            box-shadow:0 -9px 0 -6px rgba(255,174,45,.85),0 -17px 0 -14px rgba(255,255,255,.55);
            pointer-events:none;
        }
        .gtr-home-welcome-mark{
            min-height:185px;display:flex;align-items:center;justify-content:center;
            border-right:1px solid rgba(158,220,241,.43);padding-right:22px;
        }
        .gtr-home-welcome-mark svg{display:block;width:190px;max-width:100%;height:auto;filter:drop-shadow(0 8px 15px rgba(0,0,0,.34));}
        .gtr-home-welcome-copy{min-width:0;position:relative;z-index:1;}
        .gtr-home-welcome-kicker{
            margin-bottom:7px;color:#FFD45E;font-size:12px;font-weight:950;
            letter-spacing:2px;line-height:1.3;
        }
        .gtr-home-welcome-title{
            color:#FFFFFF;font-size:clamp(27px,2.2vw,39px);font-weight:950;
            line-height:1.12;letter-spacing:-.9px;text-shadow:0 2px 8px rgba(0,0,0,.24);
        }
        .gtr-home-welcome-title .gtr-welcome-brand{color:#FFD21F;}
        .gtr-home-welcome-actions{
            display:flex;align-items:center;flex-wrap:wrap;gap:12px;
            margin-top:15px;color:#F7FBFF;font-size:15px;font-weight:850;
        }
        .gtr-home-welcome-action{display:inline-flex;align-items:center;gap:8px;white-space:nowrap;}
        .gtr-home-welcome-action .action-icon{font-size:21px;line-height:1;}
        .gtr-home-welcome-divider{width:1px;height:25px;background:rgba(219,239,251,.55);margin:0 2px;}
        .gtr-home-welcome-desc{
            margin-top:11px;color:#E5F2FB;font-size:16px;font-weight:650;
            line-height:1.45;font-style:italic;
        }
        .gtr-home-welcome-steps{
            display:inline-flex;align-items:center;justify-content:center;gap:15px;
            margin-top:13px;padding:10px 23px;max-width:100%;
            border:1px solid rgba(255,248,196,.9);border-radius:999px;
            background:linear-gradient(105deg,#FFB000 0%,#FFDA31 48%,#FF9B18 100%);
            color:#102D4C;font-size:clamp(14px,1.35vw,21px);font-weight:1000;
            letter-spacing:.6px;line-height:1.2;white-space:nowrap;
            box-shadow:0 6px 0 rgba(119,67,5,.22),0 10px 22px rgba(0,0,0,.18);
        }
        .gtr-home-welcome-steps b{color:#A94C08;font-size:20px;}
        .gtr-home-welcome-globe{
            display:flex;align-items:center;justify-content:center;min-width:0;
            opacity:.98;filter:drop-shadow(0 0 17px rgba(0,187,235,.28));
        }
        .gtr-home-welcome-globe svg{width:100%;max-width:215px;height:auto;}
        @media(max-width:1100px){
            .gtr-home-welcome{grid-template-columns:155px minmax(0,1fr);gap:18px;padding:20px 22px;}
            .gtr-home-welcome-mark{min-height:165px;padding-right:15px;}
            .gtr-home-welcome-mark svg{width:140px;}
            .gtr-home-welcome-globe{display:none;}
        }
        @media(max-width:650px){
            .gtr-home-welcome{grid-template-columns:58px minmax(0,1fr);gap:13px;padding:17px 15px;min-height:0;}
            .gtr-home-welcome-mark{min-height:0;border-right:0;padding:0;align-items:flex-start;}
            .gtr-home-welcome-mark svg{width:58px;margin-top:4px;}
            .gtr-home-welcome-kicker{font-size:9px;letter-spacing:1px;}
            .gtr-home-welcome-title{font-size:21px;letter-spacing:-.4px;}
            .gtr-home-welcome-actions{gap:8px;margin-top:11px;font-size:12px;}
            .gtr-home-welcome-action{gap:5px;}
            .gtr-home-welcome-action .action-icon{font-size:16px;}
            .gtr-home-welcome-divider{height:18px;}
            .gtr-home-welcome-desc{font-size:12px;margin-top:8px;}
            .gtr-home-welcome-steps{grid-column:2;justify-self:start;gap:8px;margin-top:10px;padding:8px 12px;font-size:12px;}
            .gtr-home-welcome-steps b{font-size:14px;}
        }
        @media(prefers-reduced-motion:reduce){
            .gtr-home-welcome,.gtr-home-welcome:after{scroll-behavior:auto;}
        }
        </style>
        <div class="gtr-home-welcome" role="region" aria-label="Welcome to Global Threat Radar">
          <div class="gtr-home-welcome-mark" aria-hidden="true">
            <svg viewBox="0 0 220 230" xmlns="http://www.w3.org/2000/svg">
              <defs>
                <linearGradient id="gtr-shield-edge" x1="0" y1="0" x2="1" y2="1">
                  <stop stop-color="#FFF0B8"/><stop offset=".48" stop-color="#F6A12A"/><stop offset="1" stop-color="#32D9B1"/>
                </linearGradient>
                <linearGradient id="gtr-shield-fill" x1="0" y1="0" x2="1" y2="1">
                  <stop stop-color="#143C69"/><stop offset="1" stop-color="#06192F"/>
                </linearGradient>
              </defs>
              <circle cx="110" cy="112" r="101" fill="none" stroke="#16BFEA" stroke-opacity=".22" stroke-width="2"/>
              <circle cx="110" cy="112" r="88" fill="none" stroke="#16BFEA" stroke-opacity=".16" stroke-width="2" stroke-dasharray="4 8"/>
              <path d="M110 13 188 43v68c0 51-31 82-78 105-47-23-78-54-78-105V43z" fill="#05172A" stroke="url(#gtr-shield-edge)" stroke-width="8" stroke-linejoin="round"/>
              <path d="M110 25 176 50v60c0 42-24 69-66 90-42-21-66-48-66-90V50z" fill="url(#gtr-shield-fill)" stroke="#9EDDF1" stroke-opacity=".55" stroke-width="2"/>
              <path d="M74 67q36-34 72 0M84 80q26-24 52 0M96 92q14-13 28 0" fill="none" stroke="#FFBD35" stroke-width="7" stroke-linecap="round"/>
              <text x="110" y="137" font-family="Arial,sans-serif" font-size="48" font-weight="900" fill="#FFFFFF" text-anchor="middle">GTR</text>
              <circle cx="110" cy="169" r="25" fill="#0A4F75" stroke="#55E9EC" stroke-width="3"/>
              <path d="M87 168q23-14 46 0M91 177q19 10 38 0M110 145q-17 23 0 48M110 145q17 23 0 48" fill="none" stroke="#65D9E7" stroke-width="2" opacity=".95"/>
              <path d="m100 189 7 7 15-18" fill="none" stroke="#6AF18A" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
          <div class="gtr-home-welcome-copy">
            <div class="gtr-home-welcome-kicker">YOUR EVERYDAY DIGITAL SAFETY COMPANION</div>
            <div class="gtr-home-welcome-title">Welcome to <span class="gtr-welcome-brand">GTR</span> — Think before you click.</div>
            <div class="gtr-home-welcome-actions">
              <span class="gtr-home-welcome-action"><span class="action-icon">▣</span>Check Messages</span>
              <span class="gtr-home-welcome-divider"></span>
              <span class="gtr-home-welcome-action"><span class="action-icon">↗</span>Verify Links</span>
              <span class="gtr-home-welcome-divider"></span>
              <span class="gtr-home-welcome-action"><span class="action-icon">▤</span>Review Files</span>
            </div>
            <div class="gtr-home-welcome-desc">Make confident and safer digital decisions, every day.</div>
            <div class="gtr-home-welcome-steps"><span>THINK</span><b>•</b><span>CHECK</span><b>•</b><span>STAY SAFE</span></div>
          </div>
          <div class="gtr-home-welcome-globe" aria-hidden="true">
            <svg viewBox="0 0 240 220" xmlns="http://www.w3.org/2000/svg">
              <defs>
                <radialGradient id="gtr-globe-fill" cx="34%" cy="28%" r="72%">
                  <stop stop-color="#1C9BCE" stop-opacity=".55"/><stop offset=".72" stop-color="#075078" stop-opacity=".28"/><stop offset="1" stop-color="#03213E" stop-opacity=".08"/>
                </radialGradient>
              </defs>
              <circle cx="120" cy="110" r="91" fill="url(#gtr-globe-fill)" stroke="#1CC8F3" stroke-width="2.5"/>
              <ellipse cx="120" cy="110" rx="43" ry="91" fill="none" stroke="#21C7EF" stroke-opacity=".68" stroke-width="1.6"/>
              <ellipse cx="120" cy="110" rx="72" ry="91" fill="none" stroke="#21C7EF" stroke-opacity=".38" stroke-width="1.3"/>
              <ellipse cx="120" cy="110" rx="90" ry="31" fill="none" stroke="#21C7EF" stroke-opacity=".55" stroke-width="1.5"/>
              <ellipse cx="120" cy="110" rx="90" ry="62" fill="none" stroke="#21C7EF" stroke-opacity=".34" stroke-width="1.2"/>
              <path d="M55 74 76 57l19 6 8 18-18 11-17-5zM119 45l17 12-3 18-16 8-7-17zM149 79l23-8 20 17-9 17-24-2-12-13zM75 126l23-11 17 12-6 22-25 8-14-14zM132 132l22-14 23 9-3 23-24 13-19-15z" fill="#27C7D8" fill-opacity=".32" stroke="#47DFF0" stroke-opacity=".55" stroke-width="1"/>
              <g fill="#8BF7FF">
                <circle cx="77" cy="88" r="3"/><circle cx="119" cy="66" r="3"/><circle cx="164" cy="91" r="3"/>
                <circle cx="94" cy="146" r="3"/><circle cx="156" cy="151" r="3"/><circle cx="136" cy="109" r="3"/>
              </g>
              <path d="M27 185q93 30 186-6" fill="none" stroke="#16D7F0" stroke-width="4" stroke-linecap="round" opacity=".8"/>
            </svg>
          </div>
        </div>"""),
        unsafe_allow_html=True,
    )

    render_home_scam_news_ticker()

    primary_tiles = [
        ("link", "link", "Check a Link", "Find out whether a website has known warning signs or phishing reports.", "Check Link →", "Check a link"),
        ("message", "message", "Check a Message", "Review SMS, WhatsApp and email for common scam warning signs.", "Check Message →", "Check a message"),
        ("file", "file", "Check a File", "Compare files with known threat records without running the file.", "Check File →", "Check a file"),
        ("help", "news", "Scam News & Global Fraud", "Follow official fraud warnings and see the latest published reporting figures.", "Open Scam Watch →", "Scam News & Global Fraud"),
    ]
    primary_cols = st.columns(4, gap="medium")
    for col, (art_key, css_class, title, description, button_label, target_page) in zip(primary_cols, primary_tiles):
        with col:
            with st.container():
                art = dashboard_art_data_uri(art_key)
                icon = "↗" if art_key == "link" else "☏" if art_key == "message" else "▤"
                st.markdown(
                    f'<div class="gtr-home-primary-card {css_class}"><img class="card-art" src="{art}" alt="{html_text(title)} illustration">'
                    f'<div class="gtr-home-card-content"><div class="gtr-home-card-icon">{icon}</div>'
                    f'<div class="gtr-home-card-title">{html_text(title)}</div>'
                    f'<div class="gtr-home-card-description">{html_text(description)}</div></div></div>',
                    unsafe_allow_html=True,
                )
                st.button(button_label, type="secondary", use_container_width=False,
                          on_click=navigate_to, args=(target_page,),
                          key="home_glossy_" + css_class)

    secondary_tiles = [
        ("help", "help", "Report Fraud & Get Help", "Official complaint portals, helplines and step-by-step guidance.", "Get Help →", "Report fraud & get help"),
        ("history", "history", "My Checks", "View and manage your recent safety checks.", "View History →", "My checks"),
        ("plans", "plans", "Plans & Billing", "View account options and available plans.", "View Plans →", "Plans & billing"),
        ("tools", "tools", "More Tools", "Explore additional safety tools, sources and GTR information.", "Explore Tools →", "More tools"),
    ]
    secondary_cols = st.columns(4, gap="small")
    for col, (art_key, css_class, title, description, button_label, target_page) in zip(secondary_cols, secondary_tiles):
        with col:
            with st.container():
                art = dashboard_art_data_uri(art_key)
                st.markdown(
                    f'<div class="gtr-home-secondary-card {css_class}"><img class="small-art" src="{art}" alt="">'
                    f'<div class="gtr-home-small-content"><div class="gtr-home-small-title">{html_text(title)}</div>'
                    f'<div class="gtr-home-small-copy">{html_text(description)}</div></div></div>',
                    unsafe_allow_html=True,
                )
                st.button(button_label, type="secondary", use_container_width=False,
                          on_click=navigate_to, args=(target_page,),
                          key="home_glossy_secondary_" + art_key)

    if access_role == "owner":
        st.button("⚙ Owner Control Centre", on_click=navigate_to,
                  args=("Owner Control Centre",), key="home_owner_control_link")

    st.markdown(
        """<div class="gtr-home-benefits">
        <div class="gtr-home-benefit"><span class="benefit-icon">🛡</span><span>Checks available global<br>threat reports</span></div>
        <div class="gtr-home-benefit"><span class="benefit-icon">⌕</span><span>Reviews common scam<br>warning signs</span></div>
        <div class="gtr-home-benefit"><span class="benefit-icon">⚡</span><span>Fast, simple guidance<br>for everyday decisions</span></div>
        <div class="gtr-home-benefit"><span class="benefit-icon">🇮🇳</span><span>Made for everyday<br>users in India</span></div>
        </div><div class="gtr-home-bottom-ribbon"></div>""",
        unsafe_allow_html=True,
    )
    st.caption("GTR is an independent Indian online-safety project. It checks available information for warning signs; no result can guarantee that a link, message or file is safe.")


elif page == "Personal Data Leak Check":
    render_personal_exposure_page()


elif page == "My Dark Web / Deep Web Exposure":
    render_personal_exposure_page(darkweb_mode=True)


elif page == "Dark Web Watch":
    render_dark_web_watch_page()


elif page == "Scam News & Global Fraud":
    # Load the shared feed snapshot before any section reads source status.
    # This prevents the Official Feeds panel from referencing an undefined variable.
    news_snapshot = get_scam_news_snapshot()
    st.markdown('<div class="hero-kicker">GTR / SCAM WATCH</div><div class="hero-title">Scam News & Global Fraud Tracker</div>', unsafe_allow_html=True)
    st.write(
        "A friendly place to learn about online safety. We bring together official updates and practical "
        "examples so you can recognise unusual requests, check information and feel more confident online."
    )
    st.caption("These updates are here to inform and empower — not to create fear. You are in control of what you read and what action you take.")

    refresh_col, refreshed_col = st.columns([1.2, 4], vertical_alignment="center")
    with refresh_col:
        if st.button("↻ Refresh headlines", type="primary", use_container_width=True, key="refresh_scam_news"):
            get_scam_news_snapshot.clear()
            st.rerun()
    with refreshed_col:
        st.caption("The live official-source feed refreshes every 5 minutes while this page is open. Headlines are cached for up to 5 minutes.")

    st.markdown("### Everyday tips that help you stay in control")
    st.info(
        "You do not need to be a technology expert to stay safer online. A few simple habits help: "
        "keep private codes to yourself, check unusual requests through an official app, and take a moment "
        "before paying or sharing information."
    )
    st.markdown(scam_safety_ticker_html(), unsafe_allow_html=True)

    st.markdown("### Global fraud snapshot")
    stats = fraud_statistics()
    for start in range(0, len(stats), 3):
        stat_cols = st.columns(min(3, len(stats) - start), gap="small")
        for col, stat in zip(stat_cols, stats[start:start + 3]):
            with col:
                with st.container(border=True):
                    st.caption(stat["region"])
                    st.metric(stat["label"], stat["value"])
                    st.caption(stat["period"])
                    st.write(stat["detail"])
                    st.link_button("Read original source ↗", stat["url"], use_container_width=True)
                    with st.expander("What this figure counts"):
                        st.write(stat["method"])
                        st.caption(stat["source"])

    st.warning(
        "There is no single verified live counter for every fraud incident worldwide. "
        "These figures cover different countries, reporting systems and definitions. "
        "They must not be added together or presented as one global case total. "
        "Fraud is also under-reported in many countries."
    )

    st.divider()
    st.markdown("### Where scam-centre operations have been documented")
    st.caption(
        "This is an evidence-based location overview, not a ranking of citizens or nationalities. "
        "Some people forced to work in scam compounds are trafficking victims themselves."
    )
    hubs = scam_centre_hubs()
    hub_cols = st.columns(2, gap="small")
    for index, hub in enumerate(hubs):
        with hub_cols[index % 2]:
            with st.container(border=True):
                st.markdown("**" + html_text(hub["location"]) + "**")
                st.caption(hub["assessment"])
                st.write(hub["detail"])
                st.link_button("Read source ↗", hub["url"], use_container_width=False)

    st.markdown("### Country rankings: where fraud complaints were reported")
    st.write(
        "The FBI IC3 2025 report lists foreign countries where complainants were located. "
        "These figures describe people reporting to a US service — they do NOT identify where scammers live or operate."
    )
    complainants = country_complaint_statistics()
    st.dataframe(
        pd.DataFrame([
            {"Rank": index + 1, "Country of complainant": row["country"], "IC3 complaints": row["complaints"]}
            for index, row in enumerate(complainants)
        ]),
        use_container_width=True,
        hide_index=True,
    )
    st.caption("Source: FBI Internet Crime Report 2025, International Complaint Countries.")
    st.link_button(
        "Read FBI 2025 Internet Crime Report ↗",
        "https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf",
        use_container_width=False,
    )
    st.warning(
        "There is no reliable worldwide league table of the nationality of individual scammers. "
        "Scam operations are transnational; phone numbers, caller IDs, websites, payment accounts and server locations can all be misleading."
    )

    st.markdown("### Where reported fraudulent wire payments were sent")
    st.caption(
        "The FBI IC3 report also lists destinations appearing in international wire-transaction complaints. "
        "A destination is not proof that a scammer is based there."
    )
    wire_destinations = wire_destination_statistics()
    st.dataframe(
        pd.DataFrame([
            {
                "Rank": index + 1,
                "Reported destination": row["country_or_territory"],
                "Transactions": row["reported_transactions"],
            }
            for index, row in enumerate(wire_destinations)
        ]),
        use_container_width=True,
        hide_index=True,
    )
    st.caption("Source: FBI Internet Crime Report 2025, Highest International Wire Transaction Destinations.")

    st.divider()
    st.markdown("### Global fraud resilience ranking")
    resilience = fraud_resilience_rankings()
    st.write(
        "This is a country-level comparison of fraud exposure and protective readiness — "
        "not a ranking of criminal nationalities or where individual scammers live."
    )
    st.caption(
        f"Latest published edition: {resilience['year']} · "
        f"{resilience['coverage']} countries covered · {resilience['source']}"
    )
    resilience_cols = st.columns(2, gap="medium")
    with resilience_cols[0]:
        st.markdown("**Most protected countries**")
        st.dataframe(
            pd.DataFrame([
                {"Rank": index + 1, "Country": country}
                for index, country in enumerate(resilience["most_protected"])
            ]),
            use_container_width=True,
            hide_index=True,
        )
    with resilience_cols[1]:
        st.markdown("**Least safeguarded group highlighted by the index**")
        st.dataframe(
            pd.DataFrame({"Country": resilience["least_safeguarded_group"]}),
            use_container_width=True,
            hide_index=True,
        )
    st.caption(resilience["method"])
    st.link_button("Read the Sumsub Global Fraud Index 2025 ↗", resilience["url"], use_container_width=False)
    st.info(
        "Country-level indicators describe systems and reported patterns. They should never be used "
        "to judge a person, business or message by nationality or location alone."
    )

    st.divider()
    st.markdown("### AI-powered scams: what to watch for")
    st.write(
        "AI can make fraudulent messages, voices, faces and videos more convincing. "
        "Do not use spelling mistakes, a familiar voice or a live-looking video as proof of authenticity."
    )
    ai_alerts = ai_scam_alerts()
    ai_cols = st.columns(2, gap="small")
    for index, alert in enumerate(ai_alerts):
        with ai_cols[index % 2]:
            with st.container(border=True):
                st.markdown("**" + html_text(alert["title"]) + "**")
                st.caption(alert["example"])
                st.warning(alert["warning"])
                st.markdown("**What to do:** " + html_text(alert["action"]))
                st.link_button("Official advice ↗", alert["url"], use_container_width=False)

    st.markdown("#### Simple rule for AI voice or video calls")
    st.error(
        "Pause. End the call. Call the person back on a number already saved in your phone. "
        "Ask a question or use a family code phrase that is not posted online. Never transfer money based only on a voice or video call."
    )

    st.divider()
    st.markdown("### Country-by-country fraud news")
    st.caption(
        "Browse current scam and fraud updates from official agencies in India, the United States, "
        "the United Kingdom, Canada and Singapore. Some global advisories are shown separately below."
    )
    render_country_news_feed()

    st.divider()
    st.markdown("### Dark Web Watch — ongoing ransomware leak-site claims")
    st.caption("Provider-attributed dark-web source alerts. A listing is a reported claim, not independently confirmed proof of a breach.")
    render_dark_web_watch_page()

    st.divider()
    st.markdown("### Latest scam and fraud news")
    st.caption("Official-source headlines are filtered for scam, fraud, phishing, impersonation and related public warnings.")

    render_latest_scam_news_feed()

    st.divider()
    st.markdown("### Official feeds")
    source_cols = st.columns(2, gap="small")
    for index, source in enumerate(news_snapshot.get("sources", [])):
        with source_cols[index % 2]:
            status = source.get("status", "Unknown")
            if status == "Available":
                st.success(source["name"] + " · " + str(source["count"]) + " matching items")
            elif status == "No matching scam headlines":
                st.info(source["name"] + " · no matching items in this feed refresh")
            else:
                st.warning(source["name"] + " · temporarily unavailable")
            st.caption(source["region"] + " · " + source["url"])

    st.info(
        "For immediate financial cyber fraud in India: contact your bank or payment provider straight away "
        "and call 1930. You can also report at cybercrime.gov.in."
    )


elif page == "Check a link":
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-link-hero{
          position:relative;display:grid;grid-template-columns:minmax(0,1fr) 170px;gap:20px;
          align-items:center;overflow:hidden;margin:0 0 16px;padding:23px 26px;
          border:1px solid #164A70;border-left:6px solid #F29A2E;border-radius:20px;
          background:
            radial-gradient(circle at 92% 18%,rgba(0,190,235,.25),transparent 27%),
            radial-gradient(circle at 4% 110%,rgba(244,145,37,.22),transparent 28%),
            linear-gradient(112deg,#071D39 0%,#0B3158 58%,#073E59 100%);
          box-shadow:0 12px 28px rgba(9,43,70,.18);color:#FFFFFF;
        }
        .gtr-link-kicker{font-size:10px;font-weight:950;letter-spacing:1.9px;color:#FFD178;margin-bottom:7px;}
        .gtr-link-title{font-size:clamp(27px,3vw,40px);font-weight:950;line-height:1.08;letter-spacing:-.8px;color:#FFFFFF;}
        .gtr-link-title span{color:#FFD05B;}
        .gtr-link-subtitle{margin-top:8px;color:#E2F0F8;font-size:14px;line-height:1.5;font-weight:550;max-width:780px;}
        .gtr-link-hero-art{display:flex;align-items:center;justify-content:center;font-size:92px;line-height:1;
          filter:drop-shadow(0 8px 15px rgba(0,0,0,.3));}
        .gtr-link-skills{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:0 0 16px;}
        .gtr-link-skill{position:relative;overflow:hidden;display:flex;align-items:flex-start;gap:12px;
          min-height:104px;padding:15px 16px;border-radius:16px;border:1px solid transparent;
          box-shadow:0 6px 16px rgba(22,48,70,.08);}
        .gtr-link-skill:after{content:"";position:absolute;right:-22px;bottom:-39px;width:115px;height:90px;
          border-radius:50%;background:rgba(255,255,255,.15);}
        .gtr-link-skill.navy{background:linear-gradient(135deg,#0D3154,#175C84);border-color:#2B6A91;color:#FFFFFF;}
        .gtr-link-skill.saffron{background:linear-gradient(135deg,#FFF0DD,#FFDAA8);border-color:#EFC28C;color:#55351B;}
        .gtr-link-skill.green{background:linear-gradient(135deg,#E8F4EC,#CBE8D5);border-color:#B8D9C2;color:#194C35;}
        .gtr-link-skill-icon{flex:0 0 43px;width:43px;height:43px;display:flex;align-items:center;justify-content:center;
          border-radius:13px;background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.35);font-size:24px;}
        .gtr-link-skill.saffron .gtr-link-skill-icon,.gtr-link-skill.green .gtr-link-skill-icon{
          background:rgba(255,255,255,.68);border-color:rgba(255,255,255,.8);}
        .gtr-link-skill-copy{position:relative;z-index:1;min-width:0;}
        .gtr-link-skill-copy strong{display:block;font-size:15px;font-weight:950;line-height:1.2;margin-bottom:5px;}
        .gtr-link-skill-copy span{display:block;font-size:11px;font-weight:650;line-height:1.4;opacity:.94;}
        .gtr-link-form-heading{font-size:17px;font-weight:950;color:#183B58;margin:0 0 5px;}
        .gtr-link-form-sub{font-size:12px;line-height:1.45;color:#4C6272;margin-bottom:11px;}
        .gtr-link-form-anchor{height:0;overflow:hidden;}
        .gtr-link-result-kicker{margin:18px 0 8px;color:#B66518;font-size:12px;font-weight:950;letter-spacing:1.5px;}
        /* Strong, consistent typography and explicit contrast for all three skill cards. */
        .gtr-link-hero{grid-template-columns:minmax(0,1fr) 190px;min-height:218px;padding:25px 30px;}
        .gtr-link-title{font-size:clamp(31px,3.1vw,44px);line-height:1.13;letter-spacing:-.9px;}
        .gtr-link-subtitle{font-size:16px;line-height:1.55;max-width:820px;}
        .gtr-link-hero-art{min-width:0;min-height:145px;border-left:1px solid rgba(164,219,241,.22);
          background:radial-gradient(circle,rgba(29,190,235,.18),transparent 68%);}
        .gtr-link-hero-art svg{display:block;width:100%;max-width:165px;height:auto;filter:drop-shadow(0 7px 14px rgba(0,0,0,.28));}
        .gtr-link-skills{width:100%;max-width:100%;box-sizing:border-box;grid-template-columns:repeat(3,minmax(0,1fr));gap:13px;}
        .gtr-link-skill{box-sizing:border-box;min-width:0;min-height:126px;padding:17px 16px;gap:13px;align-items:center;}
        .gtr-link-skill-icon{flex-basis:49px;width:49px;height:49px;font-size:26px;flex-shrink:0;}
        .gtr-link-skill-copy{min-width:0;flex:1;}
        .gtr-link-skill-copy strong{font-family:inherit;display:block;font-size:18px;font-weight:950;line-height:1.22;margin:0 0 7px;letter-spacing:-.2px;}
        .gtr-link-skill-copy span{font-family:inherit;display:block;font-size:13px;font-weight:650;line-height:1.45;opacity:1;}
        .gtr-link-skill.navy .gtr-link-skill-copy strong,
        .gtr-link-skill.navy .gtr-link-skill-copy span{color:#FFFFFF!important;}
        .gtr-link-skill.saffron .gtr-link-skill-copy strong{color:#563516!important;}
        .gtr-link-skill.saffron .gtr-link-skill-copy span{color:#62472C!important;}
        .gtr-link-skill.green .gtr-link-skill-copy strong{color:#174C34!important;}
        .gtr-link-skill.green .gtr-link-skill-copy span{color:#315E46!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor){
          box-sizing:border-box;width:100%;max-width:100%;margin-top:2px;padding:20px 21px 16px!important;
          border:1px solid #D2E1E9!important;border-top:4px solid #EFA334!important;border-radius:18px!important;
          background:linear-gradient(145deg,#FFFFFF 0%,#F5F9FC 100%)!important;
          box-shadow:0 9px 23px rgba(18,48,75,.09)!important;overflow:hidden!important;}
        .gtr-link-form-heading{font-size:21px;font-weight:950;color:#173D5A;margin:0 0 6px;line-height:1.2;}
        .gtr-link-form-sub{font-size:14px;line-height:1.5;color:#4A6273;margin-bottom:13px;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stTextInput"] label,
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stCheckbox"] label{
          color:#24445C!important;font-size:14px!important;font-weight:750!important;line-height:1.45!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stTextInput"] input{
          min-height:50px!important;background:#FFFFFF!important;border:1.5px solid #AFC5D4!important;
          border-radius:12px!important;color:#173D5A!important;font-size:16px!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stCheckbox"]{
          margin:10px 0 13px!important;padding:11px 13px!important;border:1px solid #EBCB91!important;
          border-radius:12px!important;background:linear-gradient(100deg,#FFF5E4,#FFFAF2)!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stCheckbox"] label,
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stCheckbox"] label p{
          color:#385166!important;font-size:13px!important;line-height:1.45!important;white-space:normal!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stButton"] button[kind="primary"]{
          min-height:52px!important;border:1px solid #F1C15C!important;border-radius:999px!important;
          background:linear-gradient(105deg,#F4AD2F 0%,#FFD56A 52%,#F5A62B 100%)!important;
          color:#163550!important;font-size:16px!important;font-weight:950!important;
          box-shadow:0 7px 17px rgba(163,109,25,.18)!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stButton"] button[kind="primary"]:hover{
          transform:translateY(-1px);filter:brightness(1.04);}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor) [data-testid="stCaptionContainer"]{
          color:#596F80!important;font-size:11px!important;line-height:1.45!important;}
        @media(max-width:1050px){
          .gtr-link-skills{grid-template-columns:repeat(2,minmax(0,1fr));}
          .gtr-link-skill.green{grid-column:1/-1;min-height:100px;}
        }
        @media(max-width:850px){
          .gtr-link-hero{grid-template-columns:1fr 100px;padding:18px;min-height:185px;}
          .gtr-link-hero-art{min-height:100px;}
          .gtr-link-skills{grid-template-columns:1fr;}
          .gtr-link-skill,.gtr-link-skill.green{grid-column:auto;min-height:88px;}
          .gtr-link-skill-copy strong{font-size:17px;}
          .gtr-link-skill-copy span{font-size:13px;}
        }
        @media(max-width:560px){
          .gtr-link-hero{grid-template-columns:1fr;padding:18px;min-height:0;}
          .gtr-link-hero-art{display:none;}
          .gtr-link-title{font-size:27px;}
          div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-link-form-anchor){padding:15px!important;}
        }
        </style>
        <section class="gtr-link-hero">
          <div>
            <div class="gtr-link-kicker">GTR / LINK INTELLIGENCE</div>
            <div class="gtr-link-title">Pause. <span>Check the link.</span> Then decide.</div>
            <div class="gtr-link-subtitle">Inspect unfamiliar websites before you open them. GTR checks available threat reports and domain clues, then explains what the evidence means.</div>
          </div>
          <div class="gtr-link-hero-art" aria-hidden="true">
            <svg viewBox="0 0 180 170" xmlns="http://www.w3.org/2000/svg">
              <defs>
                <linearGradient id="gtr-link-shield" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#2FD9F0"/><stop offset=".5" stop-color="#176EA6"/><stop offset="1" stop-color="#0B3154"/></linearGradient>
                <linearGradient id="gtr-link-chain" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#FFD76B"/><stop offset="1" stop-color="#F39A24"/></linearGradient>
              </defs>
              <circle cx="88" cy="82" r="76" fill="none" stroke="#25D2F1" stroke-opacity=".22" stroke-width="2"/>
              <circle cx="88" cy="82" r="63" fill="none" stroke="#25D2F1" stroke-opacity=".18" stroke-dasharray="4 7" stroke-width="2"/>
              <path d="M88 15 143 35v47c0 35-20 56-55 73C53 138 33 117 33 82V35z" fill="#061A32" stroke="url(#gtr-link-shield)" stroke-width="6" stroke-linejoin="round"/>
              <path d="M88 26 132 42v39c0 28-16 46-44 61-28-15-44-33-44-61V42z" fill="#0B3458" stroke="#A6E8F7" stroke-opacity=".48" stroke-width="1.5"/>
              <path d="m70 76 13-13a17 17 0 0 1 24 24l-11 11M106 87 93 100a17 17 0 0 1-24-24l11-11" fill="none" stroke="url(#gtr-link-chain)" stroke-width="9" stroke-linecap="round"/>
              <path d="m82 91 13-13" stroke="#FFE6A0" stroke-width="8" stroke-linecap="round"/>
              <path d="m76 119 9 9 18-21" fill="none" stroke="#68E7A0" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
        </section>
        <section class="gtr-link-skills" aria-label="What GTR checks">
          <article class="gtr-link-skill navy"><div class="gtr-link-skill-icon">🛡️</div><div class="gtr-link-skill-copy"><strong>Known threat reports</strong><span>Check for phishing, malware and suspicious-domain reports from available sources.</span></div></article>
          <article class="gtr-link-skill saffron"><div class="gtr-link-skill-icon">🌐</div><div class="gtr-link-skill-copy"><strong>Website & domain clues</strong><span>Review domain reputation and available public DNS or infrastructure context.</span></div></article>
          <article class="gtr-link-skill green"><div class="gtr-link-skill-icon">🧭</div><div class="gtr-link-skill-copy"><strong>Clear next steps</strong><span>Understand the result, its limits and what to do before visiting the site.</span></div></article>
        </section>
        """),
        unsafe_allow_html=True,
    )
    st.caption("Free allowance: one completed Link check per verified Google account. Incomplete checks do not use it; retries are subject to the five-attempt daily safety cap.")
    with st.container(border=True):
        st.markdown(
            '<div class="gtr-link-form-anchor"></div>'
            '<div class="gtr-link-form-heading">Check a website address</div>'
            '<div class="gtr-link-form-sub">Paste the web address someone sent you. GTR will check it against available threat-information sources.</div>',
            unsafe_allow_html=True,
        )
        link_value = st.text_input("Paste the website link", placeholder="https://example.com", key="gtr_link_check_input")
        link_consent = st.checkbox(
            "I understand this address may be sent to external security-information providers for checking.",
            key="gtr_link_check_consent",
        )
        link_submit = st.button(
            "🛡️  Check this link",
            type="primary",
            use_container_width=True,
            disabled=not link_consent,
            key="gtr_link_check_submit",
        )
        st.caption("Privacy reminder: do not enter private links containing passwords, reset codes, session tokens or personal information. Website behaviour analysis is a separate optional scan.")
    if link_submit:
        value = link_value.strip()
        kind = classify(value)
        if not value:
            st.warning("Paste a website address first.")
        elif kind not in ("url", "domain", "ip"):
            st.warning("That does not look like a website address or public IP. Check the spelling and try again.")
        else:
            with st.spinner("Checking the website..."):
                result, profile, _quota_status = execute_limited_report(
                    lambda: investigate(value),
                    tool_key="link",
                    tool_label="Link",
                    include_ip_profile=True,
                )
                if result is not None:
                    score = assess_risk(result)
                    st.session_state.last = (result, score)
                    st.session_state.last_profile = profile
                    st.session_state.last_checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                    st.session_state.history.insert(0, {
                        "indicator": result["indicator"], "type": result["type"],
                        "assessment": score["label"], "score": score["score"],
                        "time": datetime.now(timezone.utc).isoformat()
                    })
    if st.session_state.last:
        st.markdown('<div class="gtr-link-result-kicker">GTR / LINK CHECK RESULT</div>', unsafe_allow_html=True)
        show_investigation_result(simple_view=True)

elif page == "Check a message":
    render_gtr_page_hero(
        "GTR / MESSAGE INTELLIGENCE", "Check any", "message before you act.",
        "Review SMS, WhatsApp, email and social-media messages for scam patterns, sender-authenticity gaps and possible dark-web exposure claims.",
        "💬🛡️", ("Scam pattern checks", "Sender authenticity", "Dark-web signal clues"),
    )
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-message-form-title{font-size:20px;font-weight:950;color:#173D5A;margin-bottom:5px;}
        .gtr-message-form-copy{font-size:13px;line-height:1.5;color:#4A6273;margin-bottom:12px;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-message-form-marker){
          box-sizing:border-box;width:100%;max-width:100%;margin:0 0 14px;padding:17px 19px!important;
          border:1px solid #D2E1E9!important;border-top:4px solid #EFA334!important;border-radius:18px!important;
          background:linear-gradient(145deg,#FFFFFF 0%,#F5F9FC 100%)!important;
          box-shadow:0 9px 23px rgba(18,48,75,.09)!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-message-form-marker) [data-testid="stSelectbox"] label,
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-message-form-marker) [data-testid="stTextInput"] label,
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-message-form-marker) [data-testid="stTextArea"] label{
          color:#23465E!important;font-size:13px!important;font-weight:850!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-message-form-marker) [data-testid="stTextInput"] input,
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-message-form-marker) [data-testid="stTextArea"] textarea{
          border:1.5px solid #B8CBD8!important;border-radius:11px!important;background:#FFFFFF!important;color:#173D5A!important;font-size:14px!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-message-form-marker) [data-testid="stTextArea"] textarea{min-height:165px!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-message-form-marker) [data-testid="stFormSubmitButton"] button{
          min-height:50px!important;border:1px solid #F1C15C!important;border-radius:999px!important;
          background:linear-gradient(105deg,#F4AD2F,#FFD56A)!important;color:#163550!important;
          font-size:15px!important;font-weight:950!important;box-shadow:0 7px 17px rgba(163,109,25,.16)!important;}
        </style>
        """),
        unsafe_allow_html=True,
    )
    st.caption("Free allowance: one completed Message review per verified Google account. Your pasted message is not saved in the GTR database.")
    with st.container(border=True):
        st.markdown(
            '<div class="gtr-message-form-marker"></div>'
            '<div class="gtr-message-form-title">Paste the message you received</div>'
            '<div class="gtr-message-form-copy">GTR reviews the wording locally. Do not paste passwords, OTPs, UPI PINs, bank details or other highly sensitive information.</div>',
            unsafe_allow_html=True,
        )
        with st.form("consumer_message_form"):
            source_type = st.selectbox(
                "Where did you receive it?",
                ("SMS", "WhatsApp", "Email", "Social media", "Other / not sure"),
            )
            sender_details = st.text_input(
                "Sender details shown in the original app (optional)",
                placeholder="SMS sender ID, phone number, or email address",
                help="This helps GTR review visible clues. It does not prove who sent the message.",
            )
            message_value = st.text_area("Paste the message here", height=180, placeholder="Paste the message you received...")
            message_submit = st.form_submit_button("🛡️  Review this message", type="primary", use_container_width=True)
    if message_submit:
        execute_limited_message_check(message_value, sender_details, source_type)
    review = st.session_state.message_review
    if review:
        report = review.get("report", {})
        st.divider()
        st.markdown('<div class="hero-kicker">GTR / MESSAGE INTELLIGENCE</div>', unsafe_allow_html=True)
        st.markdown("### Message Intelligence Report")
        render_dark_web_alert(
            review.get("dark_web") or assess_dark_web_indicators(""),
            "Assessment is based on the pasted message and optional sender label only. The message text is not stored in investigation history.",
        )
        if review["level"] == "High caution":
            st.error("HIGH CAUTION  ·  " + review["summary"])
        elif review["level"] in ("Caution advised", "Check before acting", "Unverified — sender not authenticated"):
            st.warning(review["level"].upper() + "  ·  " + review["summary"])
        else:
            st.info(review["level"].upper() + "  ·  " + review["summary"])

        authenticity = review.get("authenticity", {})
        st.warning(
            "SENDER NOT AUTHENTICATED  ·  "
            + authenticity.get(
                "important_note",
                "The pasted message does not prove who sent it. Verify independently before acting.",
            )
        )

        st.markdown("#### Message profile")
        p1, p2 = st.columns(2)
        with p1:
            st.markdown("**Likely message category**")
            st.write(report.get("message_type", "Category not determined"))
        with p2:
            st.markdown("**Format**")
            st.write(report.get("format", "Text message / notification"))

        st.markdown("**What the message appears to be asking**")
        st.write(report.get("apparent_intent", "Purpose not determined."))

        metric_cols = st.columns(4)
        metric_cols[0].metric("Threat indicators", len(review["signals"]))
        metric_cols[1].metric("Authenticity", "Not verified")
        metric_cols[2].metric("Links found", len(review["links"]))
        metric_cols[3].metric("Message length", f"{review['message_length']} chars")

        if report.get("financial_values"):
            st.markdown("#### Financial figures extracted")
            st.caption("These are amounts stated in the message, not balances verified by GTR.")
            st.dataframe(
                pd.DataFrame([
                    {"Message field": item["label"], "Stated amount": item["display"]}
                    for item in report["financial_values"]
                ]),
                use_container_width=True,
                hide_index=True,
            )

        if report.get("masked_account_reference"):
            st.caption("Account reference found: " + report["masked_account_reference"] + " (masked for privacy)")

        if report.get("named_entities"):
            st.markdown("#### Organisations mentioned")
            for entity in report["named_entities"]:
                st.write("**" + entity["name"] + "** — " + entity["status"])

        st.markdown("#### Link assessment")
        st.write(report.get("link_summary", "No link assessment available."))
        if review["links"]:
            for url in review["links"]:
                st.code(url, language=None)
            st.caption("GTR has extracted the link from the text but has not opened, expanded or verified its destination in this report.")

        st.markdown("#### Why GTR raised a warning")
        if review["signals"]:
            for item in review["signals"]:
                st.markdown(
                    '<div class="gtr-warning-card"><strong>WARNING SIGN · '
                    + html_text(item["signal"])
                    + '</strong><div>' + html_text(item["explanation"]) + '</div></div>',
                    unsafe_allow_html=True,
                )
        else:
            st.warning(
                "No known scam wording was detected. This does NOT mean the message is genuine: "
                "the sender is not authenticated and new scams may use unfamiliar wording."
            )

        if review["links"]:
            st.markdown("#### Link / IP country and network lookup")
            st.caption(
                "Optional, user-initiated lookup. GTR checks the link host's public DNS addresses "
                "and their IP registration country. It does not open the link or follow redirects."
            )
            st.caption(
                "For a shortened link, this shows the shortener service's network—not the hidden "
                "destination. The IP registration country is not proof of the sender's or link creator's country."
            )
            if st.button(
                "Check hosting IP and country",
                type="primary",
                use_container_width=True,
                key="gtr_message_country_lookup",
            ):
                with st.spinner("Checking public DNS and IP registration records..."):
                    try:
                        st.session_state.message_link_country_lookup = {
                            "links": list(review["links"]),
                            "results": lookup_message_link_locations(review["links"]),
                        }
                    except Exception:
                        st.session_state.message_link_country_lookup = {
                            "links": list(review["links"]),
                            "results": [],
                            "error": "The public DNS or IP registration lookup is temporarily unavailable.",
                        }

            country_lookup = st.session_state.get("message_link_country_lookup") or {}
            if country_lookup.get("links") == list(review["links"]):
                if country_lookup.get("error"):
                    st.warning(country_lookup["error"])
                for link_result in country_lookup.get("results", []):
                    with st.container(border=True):
                        st.markdown("**Host:** " + html_text(link_result["host"]))
                        if link_result.get("is_shortener"):
                            st.warning(
                                "This is a URL shortener host. Its IP country is not the final destination's country."
                            )
                        if link_result.get("ips"):
                            for ip_record in link_result["ips"]:
                                country_value = ip_record.get("country") or "Country not supplied by registry"
                                ip_value = ip_record.get("ip", "")
                                st.markdown(
                                    "**IP address:** " + html_text(ip_value)
                                    + "  ·  **Registry country:** " + html_text(country_value)
                                )
                                if ip_record.get("network_name"):
                                    st.caption("Network: " + html_text(ip_record["network_name"]))
                                link_cols = st.columns(3)
                                if ip_record.get("rdap_url"):
                                    with link_cols[0]:
                                        st.link_button("IP registry record", ip_record["rdap_url"])
                                if ip_record.get("ipinfo_url"):
                                    with link_cols[1]:
                                        st.link_button("Estimated IP location", ip_record["ipinfo_url"])
                                if ip_record.get("country_map_url"):
                                    with link_cols[2]:
                                        st.link_button("View country map", ip_record["country_map_url"])
                                st.caption(ip_record.get("note", "Country is based on IP registration metadata."))
                        else:
                            st.info(link_result.get("note") or "No public IP country record was returned.")

        st.markdown("#### Origin and authenticity")
        st.warning(report.get("origin_status", "Sender authenticity could not be established."))
        st.caption(
            "A sender name, phone number, email address, organisation name or signature supplied in text "
            "is only a clue. GTR does not mark a message as authentic unless the sender is checked through "
            "an independent trusted source."
        )
        with st.expander("What GTR cannot verify from pasted text"):
            for item in report.get("verification_gaps", []):
                st.write("• " + item)
        with st.expander("Evidence used in this assessment"):
            for item in report.get("assessment_basis", []):
                st.write("• " + item)
            st.caption(review.get("method", "Pattern analysis only."))

        st.markdown("#### Recommended safe actions")
        for index, tip in enumerate(review["next_steps"], start=1):
            st.markdown(
                '<div class="gtr-safe-card"><strong>RECOMMENDED ACTION '
                + str(index) + '</strong><div>' + html_text(tip) + '</div></div>',
                unsafe_allow_html=True,
            )

        st.caption("GTR's message report is a pattern-based assessment of the text supplied. It is not a forensic sender trace, a verified broker statement or a guarantee that a message is fraudulent.")

elif page == "Check a file":
    render_gtr_page_hero(
        "GTR / FILE INTELLIGENCE", "Check a file", "before you open it.",
        "Calculate a file's digital fingerprints and compare them with available threat-information sources. GTR does not execute the file.",
        "📁🛡️", ("SHA-256 & file hashes", "Known malware reports", "Dark-web signal clues"),
    )
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-file-form-title{font-size:20px;font-weight:950;color:#173D5A;margin-bottom:5px;}
        .gtr-file-form-copy{font-size:13px;line-height:1.5;color:#4A6273;margin-bottom:12px;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-file-form-marker){
          box-sizing:border-box;width:100%;max-width:100%;margin:0 0 14px;padding:18px 20px!important;
          border:1px solid #D2E1E9!important;border-top:4px solid #EFA334!important;border-radius:18px!important;
          background:linear-gradient(145deg,#FFFFFF 0%,#F5F9FC 100%)!important;
          box-shadow:0 9px 23px rgba(18,48,75,.09)!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-file-form-marker) [data-testid="stFileUploader"]{
          padding:13px;border:1px dashed #8EADC3;border-radius:13px;background:#F8FBFD;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-file-form-marker) [data-testid="stFileUploader"] label{color:#23465E!important;font-weight:850!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-file-form-marker) [data-testid="stCheckbox"]{
          margin:10px 0;padding:11px 13px;border:1px solid #EBCB91;border-radius:12px;background:linear-gradient(100deg,#FFF5E4,#FFFAF2);}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-file-form-marker) [data-testid="stCheckbox"] label,
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-file-form-marker) [data-testid="stCheckbox"] label p{
          color:#385166!important;font-size:13px!important;line-height:1.45!important;white-space:normal!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-file-form-marker) [data-testid="stButton"] button[kind="primary"]{
          min-height:50px!important;border:1px solid #F1C15C!important;border-radius:999px!important;
          background:linear-gradient(105deg,#F4AD2F,#FFD56A)!important;color:#163550!important;
          font-size:15px!important;font-weight:950!important;box-shadow:0 7px 17px rgba(163,109,25,.16)!important;}
        .gtr-file-selected{margin:11px 0;padding:12px 14px;border:1px solid #C9DCE8;border-left:5px solid #2582B4;
          border-radius:12px;background:linear-gradient(100deg,#EDF6FC,#FFFFFF);color:#34556C;font-size:13px;line-height:1.5;}
        @media(max-width:650px){div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-file-form-marker){padding:14px!important;}}
        </style>
        """),
        unsafe_allow_html=True,
    )
    st.caption("Free allowance: one completed File check per verified Google account. The file is hashed in memory and is not executed.")
    with st.container(border=True):
        st.markdown(
            '<div class="gtr-file-form-marker"></div>'
            '<div class="gtr-file-form-title">Choose a file to inspect</div>'
            '<div class="gtr-file-form-copy">Maximum size: 20 MB. GTR calculates MD5, SHA-1 and SHA-256 in memory and checks the hashes only.</div>',
            unsafe_allow_html=True,
        )
        uploaded = st.file_uploader("Choose a file", type=None, accept_multiple_files=False, key="consumer_file_upload")
        file_consent = st.checkbox(
            "I understand the file is temporarily processed by the GTR app server and only its hashes are sent to hash-check services.",
            key="consumer_file_consent",
        )
        if uploaded is not None:
            st.markdown(
                '<div class="gtr-file-selected"><strong>Selected file:</strong> '
                + html_text(safe_display_filename(uploaded.name)) + ' · ' + f'{uploaded.size:,}' + ' bytes</div>',
                unsafe_allow_html=True,
            )
            if uploaded.size > 20 * 1024 * 1024:
                st.error("This file is larger than the 20 MB limit. Please choose a smaller file.")
            elif st.button("🛡️  Check this file", type="primary", disabled=not file_consent, use_container_width=True, key="consumer_file_check"):
                with st.spinner("Checking the file's digital identity..."):
                    result, _profile, _quota_status = execute_limited_report(
                        lambda: analyse_uploaded_file(uploaded.name, uploaded.getvalue()),
                        tool_key="file",
                        tool_label="File",
                    )
                    if result is not None:
                        score = assess_risk(result)
                        st.session_state.last = (result, score)
                        st.session_state.last_profile = None
                        st.session_state.last_checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                        dark_web = assess_dark_web_record(result)
                        st.session_state.history.insert(0, {
                            "indicator": uploaded.name, "type": "file",
                            "assessment": score["label"], "score": score["score"],
                            "dark_web_status": dark_web["status"],
                            "dark_web_keys": ", ".join(dark_web["signal_keys"]),
                            "time": datetime.now(timezone.utc).isoformat()
                        })
    st.markdown(
        '<div class="gtr-file-form-copy">🔒 <strong>Privacy:</strong> GTR does not open or run the file. Only its digital hashes are sent to the relevant checking services.</div>',
        unsafe_allow_html=True,
    )
    show_investigation_result(simple_view=True)

elif page == "Overview":
    navigate_to("Home")
    st.rerun()

elif page == "Investigate IOC":
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-ioc-hero{position:relative;isolation:isolate;display:grid;grid-template-columns:minmax(0,1fr) 125px;
          align-items:center;gap:15px;overflow:hidden;margin:0 0 14px;padding:21px 25px;
          border:1px solid #174B70;border-left:6px solid #F29A2E;border-radius:19px;
          background:radial-gradient(circle at 93% 18%,rgba(0,188,234,.24),transparent 27%),
          radial-gradient(circle at 5% 110%,rgba(244,145,37,.22),transparent 25%),
          linear-gradient(112deg,#061D39 0%,#0B3158 58%,#073C56 100%);
          box-shadow:0 12px 27px rgba(10,39,65,.16);}
        .gtr-ioc-kicker{color:#FFD178;font-size:10px;font-weight:950;letter-spacing:2px;margin-bottom:7px;}
        .gtr-ioc-title{color:#FFFFFF;font-size:clamp(29px,3vw,41px);font-weight:950;line-height:1.1;letter-spacing:-.8px;}
        .gtr-ioc-title span{color:#FFD05B;}
        .gtr-ioc-subtitle{margin-top:7px;color:#E4F0F8;font-size:14px;line-height:1.5;font-weight:550;max-width:960px;}
        .gtr-ioc-tags{display:flex;flex-wrap:wrap;gap:7px;margin-top:12px;}
        .gtr-ioc-tags span{padding:5px 9px;border:1px solid rgba(230,244,252,.25);border-radius:999px;
          background:rgba(255,255,255,.09);color:#F6FAFD;font-size:9px;font-weight:900;letter-spacing:.35px;}
        .gtr-ioc-art{display:flex;align-items:center;justify-content:center;font-size:76px;filter:drop-shadow(0 8px 15px rgba(0,0,0,.3));}
        .gtr-ioc-notice{display:flex;align-items:flex-start;gap:11px;margin:9px 0;padding:11px 14px;
          border-radius:13px;font-size:12px;line-height:1.5;font-weight:600;}
        .gtr-ioc-notice strong{font-weight:950;}
        .gtr-ioc-notice.daily{background:linear-gradient(100deg,#FFF3D9,#FFFAED);border:1px solid #EFCB7C;border-left:5px solid #E9A52F;color:#60491C;}
        .gtr-ioc-notice.daily strong{color:#7A4E0E;}
        .gtr-ioc-notice.privacy{background:linear-gradient(100deg,#EAF3FC,#F7FBFF);border:1px solid #C5DDF2;border-left:5px solid #2D82BB;color:#35536A;}
        .gtr-ioc-notice.privacy strong{color:#164F77;}
        .gtr-ioc-notice-icon{font-size:19px;line-height:1.15;flex:0 0 auto;}
        .gtr-ioc-tabs{margin-top:13px;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [role="tablist"]{
          display:flex;flex-wrap:wrap;gap:7px;border-bottom:2px solid #D8E4EB;padding:0 0 7px;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] button[role="tab"]{
          border:1px solid #D5E2E9!important;border-radius:11px!important;
          background:linear-gradient(145deg,#FFFFFF,#F1F6F9)!important;
          padding:9px 13px!important;color:#274A63!important;font-size:12px!important;font-weight:850!important;
          min-height:43px!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] button[role="tab"][aria-selected="true"]{
          background:linear-gradient(110deg,#0B3154,#155B82)!important;border-color:#347FA7!important;
          color:#FFFFFF!important;box-shadow:0 5px 12px rgba(15,57,87,.16)!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] button[role="tab"][aria-selected="true"] p{color:#FFFFFF!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-baseweb="tab-highlight"]{background:#F2A32C!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-baseweb="tab-border"]{background:#D8E4EB!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stMarkdownContainer"] p{font-weight:750;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stForm"]{
          margin-top:10px;padding:15px 16px;border:1px solid #D5E2E9;border-top:3px solid #EFA333;
          border-radius:14px;background:linear-gradient(145deg,#FFFFFF,#F6F9FB);
          box-shadow:0 7px 17px rgba(20,51,74,.06);}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stTextInput"] label,
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stFileUploader"] label{
          color:#23465E!important;font-size:13px!important;font-weight:850!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stTextInput"] input{
          min-height:47px!important;border:1.5px solid #B8CBD8!important;border-radius:11px!important;
          background:#FFFFFF!important;color:#173D5A!important;font-size:15px!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stFormSubmitButton"] button,
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stButton"] button[kind="primary"]{
          min-height:45px!important;border-radius:999px!important;
          border:1px solid #F0C15C!important;background:linear-gradient(105deg,#F4AD2F,#FFD56A)!important;
          color:#163550!important;font-size:13px!important;font-weight:950!important;
          box-shadow:0 5px 13px rgba(163,109,25,.13)!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stCheckbox"] label,
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stCheckbox"] label p{
          color:#40596B!important;font-size:12px!important;line-height:1.45!important;white-space:normal!important;}
        .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [data-testid="stMarkdownContainer"] p{
          color:#39566A;font-size:13px;line-height:1.5;}
        @media(max-width:900px){.gtr-ioc-hero{grid-template-columns:1fr 75px;padding:17px;}.gtr-ioc-art{font-size:55px;}}
        @media(max-width:650px){.gtr-ioc-hero{grid-template-columns:1fr;}.gtr-ioc-art{display:none;}
          .gtr-ioc-title{font-size:27px;}.main:has(.gtr-ioc-tabs) [data-testid="stTabs"] [role="tablist"]{gap:5px;}
          .main:has(.gtr-ioc-tabs) [data-testid="stTabs"] button[role="tab"]{padding:7px 9px!important;font-size:11px!important;}}
        </style>
        <section class="gtr-ioc-hero">
          <div>
            <div class="gtr-ioc-kicker">GTR / ADVANCED INVESTIGATION</div>
            <div class="gtr-ioc-title">What would you like to <span>check?</span></div>
            <div class="gtr-ioc-subtitle">Explore an IP address, website, vulnerability, file hash or malware family. GTR brings the available evidence together and explains what to do next.</div>
            <div class="gtr-ioc-tags"><span>🌐 IP & WEBSITE</span><span>🛡️ VULNERABILITIES</span><span>📁 FILE & HASH</span><span>🧬 MALWARE</span></div>
          </div>
          <div class="gtr-ioc-art" aria-hidden="true">🧰🛡️</div>
        </section>
        """),
        unsafe_allow_html=True,
    )
    if owner_unlimited:
        st.markdown(
            '<div class="gtr-ioc-notice daily"><span class="gtr-ioc-notice-icon">♾️</span><div><strong>Owner access:</strong> Unlimited investigations. No daily quota applies to your account.</div></div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="gtr-ioc-notice daily"><span class="gtr-ioc-notice-icon">🎟️</span><div><strong>Free allowance:</strong> One complete Advanced IOC check per verified Google account, shared across all tabs on this page. Incomplete reports do not use the allowance. A complete report may query several intelligence providers.</div></div>',
            unsafe_allow_html=True,
        )
    st.markdown(
        '<div class="gtr-ioc-notice daily"><span class="gtr-ioc-notice-icon">🎟️</span><div><strong>Free allowance:</strong> One completed Advanced IOC check per verified Google account, shared across the tabs on this page. Incomplete reports do not use it.</div></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="gtr-ioc-notice privacy"><span class="gtr-ioc-notice-icon">🔒</span><div><strong>Privacy & safety:</strong> Uploaded files are hashed in GTR\'s memory only. This feature does not execute files or send their contents to third parties. The hashes and links you query may be sent to the relevant intelligence providers. Do not submit confidential files or private URLs.</div></div>',
        unsafe_allow_html=True,
    )

    st.markdown('<div class="gtr-ioc-tabs"></div>', unsafe_allow_html=True)
    network_tab, cve_tab, hash_tab, upload_tab, family_tab, filename_tab = st.tabs([
        "🌐 IP / Website",
        "🛡️ CVE vulnerability",
        "🔎 File hash",
        "📁 Upload file",
        "🧬 Malware family",
        "📝 File name"
    ])

    with network_tab:
        st.markdown("**Check an IP address, domain or external website link**")
        with st.form("network_lookup"):
            network_value = st.text_input(
                "IP address, domain or URL",
                placeholder="Example: 89.19.223.126 or https://example.com"
            )
            network_consent = st.checkbox("I understand this address may be sent to external security-information providers.")
            network_submit = st.form_submit_button("Check IP / website", use_container_width=True, disabled=not network_consent)
        if network_submit:
            if not network_value.strip():
                st.warning("Enter an IP address, domain or URL.")
            else:
                with st.spinner("Checking the selected intelligence sources..."):
                    result, profile, _quota_status = execute_limited_report(
                        lambda: investigate(network_value.strip()),
                        tool_key="advanced_ioc",
                        tool_label="Advanced IOC",
                        include_ip_profile=True,
                    )
                    if result is not None:
                        score = assess_risk(result)
                        st.session_state.last = (result, score)
                        st.session_state.last_checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                        st.session_state.last_profile = profile
                        st.session_state.history.insert(0, {
                            "indicator": result["indicator"], "type": result["type"],
                            "assessment": score["label"], "score": score["score"],
                            "time": datetime.now(timezone.utc).isoformat()
                        })

    with cve_tab:
        st.markdown("**Check whether a CVE is listed as actively exploited and review its EPSS estimate**")
        st.caption("Uses the public CISA Known Exploited Vulnerabilities catalogue and FIRST EPSS API. This does not test your device or software version.")
        with st.form("cve_lookup"):
            cve_value = st.text_input("CVE identifier", placeholder="Example: CVE-2024-3400")
            cve_submit = st.form_submit_button("Check vulnerability", use_container_width=True)
        if cve_submit:
            value = cve_value.strip().upper()
            if not is_cve(value):
                st.warning("Enter a valid CVE identifier, for example CVE-2024-3400.")
            else:
                with st.spinner("Checking CISA KEV and FIRST EPSS..."):
                    result, _profile, _quota_status = execute_limited_report(
                        lambda: lookup_cve(value),
                        tool_key="advanced_ioc",
                        tool_label="Advanced IOC",
                    )
                    if result is not None:
                        kev = next((f for f in result["findings"] if f.get("Source", "").startswith("CISA")), {})
                        epss = next((f for f in result["findings"] if f.get("Source", "").startswith("FIRST")), {})
                        if kev.get("Result") == "Known exploited":
                            score = {"score": "—", "label": "Known exploited vulnerability", "confidence": "CISA KEV catalogue match"}
                        elif kev.get("Result") == "No match" and epss.get("Result") == "Informational":
                            score = {"score": "—", "label": "No CISA KEV listing", "confidence": "CISA catalogue checked; EPSS context returned"}
                        else:
                            score = {"score": "—", "label": "Inconclusive — partial source coverage", "confidence": "One or more vulnerability sources were unavailable"}
                        st.session_state.last = (result, score)
                        st.session_state.last_profile = None
                        st.session_state.last_checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                        st.session_state.history.insert(0, {
                            "indicator": value, "type": "cve",
                            "assessment": score["label"], "score": "—",
                            "time": datetime.now(timezone.utc).isoformat()
                        })

    with hash_tab:
        st.markdown("**Check a file's MD5, SHA-1 or SHA-256 hash**")
        with st.form("hash_lookup"):
            hash_value = st.text_input(
                "File hash",
                placeholder="Paste MD5 (32), SHA-1 (40) or SHA-256 (64) characters"
            )
            hash_submit = st.form_submit_button("Check file hash", use_container_width=True)
        if hash_submit:
            import re
            value = hash_value.strip()
            if not re.fullmatch(r"(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})", value):
                st.warning("Enter a valid MD5, SHA-1 or SHA-256 hash.")
            else:
                def hash_lookup_operation():
                    result = investigate(value)
                    hash_label = "MD5" if len(value) == 32 else ("SHA-1" if len(value) == 40 else "SHA-256")
                    result["file_hashes"] = {hash_label: value}
                    result.setdefault("findings", []).append(malwarebazaar_hash_lookup(value))
                    result.setdefault("notes", []).append(
                        "MalwareBazaar accepts MD5, SHA-1 and SHA-256 exact-hash lookups."
                    )
                    return result

                with st.spinner("Looking up the file hash..."):
                    result, _profile, _quota_status = execute_limited_report(
                        hash_lookup_operation,
                        tool_key="advanced_ioc",
                        tool_label="Advanced IOC",
                    )
                    if result is not None:
                        score = assess_risk(result)
                        st.session_state.last = (result, score)
                        st.session_state.last_profile = None
                        st.session_state.last_checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                        st.session_state.history.insert(0, {
                            "indicator": value, "type": "hash", "assessment": score["label"],
                            "score": score["score"], "time": datetime.now(timezone.utc).isoformat()
                        })

    with upload_tab:
        st.markdown("**Upload a file to calculate its hashes and check whether the exact file is already known**")
        st.caption("Maximum file size: 20 MB. GTR calculates MD5, SHA-1 and SHA-256 locally in memory. The file itself is not uploaded to VirusTotal or MalwareBazaar.")
        uploaded = st.file_uploader(
            "Choose a file from your device",
            type=None,
            accept_multiple_files=False,
            key="gtr_file_upload"
        )
        if uploaded is not None:
            st.text(f"Selected: {safe_display_filename(uploaded.name)} · {uploaded.size:,} bytes")
            advanced_file_consent = st.checkbox(
                "I understand that the selected file is temporarily processed by the GTR app server and only its hashes are sent to hash-check services.",
                key="gtr_advanced_file_consent",
            )
            if uploaded.size > 20 * 1024 * 1024:
                st.error("This prototype accepts files up to 20 MB. For larger files, calculate and paste the SHA-256 hash.")
            elif st.button("Calculate hashes and check file", use_container_width=True, disabled=not advanced_file_consent, key="run_file_check"):
                with st.spinner("Calculating hashes locally and querying hash reputation..."):
                    def upload_operation():
                        return analyse_uploaded_file(uploaded.name, uploaded.getvalue())

                    result, _profile, _quota_status = execute_limited_report(
                        upload_operation,
                        tool_key="advanced_ioc",
                        tool_label="Advanced IOC",
                    )
                    if result is not None:
                        score = assess_risk(result)
                        st.session_state.last = (result, score)
                        st.session_state.last_profile = None
                        st.session_state.last_checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                        st.session_state.history.insert(0, {
                            "indicator": uploaded.name, "type": "file",
                            "assessment": score["label"], "score": score["score"],
                            "time": datetime.now(timezone.utc).isoformat()
                        })

    with family_tab:
        st.markdown("**Search known malware-family names and signatures**")
        st.caption("Examples include names such as TrickBot or Emotet. Results are catalogue records, not a scan of your device.")
        with st.form("family_lookup"):
            family_name = st.text_input("Malware family / signature", placeholder="Enter a malware family name")
            family_submit = st.form_submit_button("Search malware family", use_container_width=True)
        if family_submit:
            if not family_name.strip():
                st.warning("Enter a malware family or signature name.")
            else:
                with st.spinner("Searching MalwareBazaar family records..."):
                    result, _profile, _quota_status = execute_limited_report(
                        lambda: lookup_malware_family(family_name.strip()),
                        tool_key="advanced_ioc",
                        tool_label="Advanced IOC",
                    )
                    if result is not None:
                        score = {
                            "score": "—",
                            "label": "Family catalogue results" if result["findings"][0]["Result"] == "Match" else result["findings"][0]["Result"],
                            "confidence": "Catalogue lookup"
                        }
                        st.session_state.last = (result, score)
                        st.session_state.last_profile = None
                        st.session_state.last_checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                        st.session_state.history.insert(0, {
                            "indicator": family_name.strip(), "type": "malware_family",
                            "assessment": score["label"], "score": "—",
                            "time": datetime.now(timezone.utc).isoformat()
                        })

    with filename_tab:
        st.markdown("**Check a file name (best used together with its hash)**")
        with st.form("filename_lookup"):
            filename_value = st.text_input("File name", placeholder="Example: invoice_update.exe")
            filename_hash = st.text_input("Optional SHA-256 hash", placeholder="Paste the file's SHA-256 hash for an exact lookup")
            filename_submit = st.form_submit_button("Check file details", use_container_width=True)
        if filename_submit:
            if not filename_value.strip():
                st.warning("Enter a file name.")
            elif filename_hash.strip():
                import re
                value = filename_hash.strip()
                if not re.fullmatch(r"[A-Fa-f0-9]{64}", value):
                    st.warning("The optional hash must be a valid 64-character SHA-256 hash.")
                else:
                    def filename_hash_operation():
                        result = investigate(value)
                        result["type"] = "file"
                        result["file_name"] = filename_value.strip()
                        result["file_hashes"] = {"SHA-256": value}
                        result.setdefault("findings", []).append(malwarebazaar_hash_lookup(value))
                        result.setdefault("notes", []).append(
                            "The file name is user-supplied context. The reputation check is based on SHA-256, not the name."
                        )
                        return result

                    with st.spinner("Checking the SHA-256 hash..."):
                        result, _profile, _quota_status = execute_limited_report(
                            filename_hash_operation,
                            tool_key="advanced_ioc",
                            tool_label="Advanced IOC",
                        )
                        if result is not None:
                            score = assess_risk(result)
                            st.session_state.last = (result, score)
                            st.session_state.last_profile = None
                            st.session_state.last_checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                            st.session_state.history.insert(0, {
                                "indicator": filename_value.strip(), "type": "file",
                                "assessment": score["label"], "score": score["score"],
                                "time": datetime.now(timezone.utc).isoformat()
                            })
            else:
                st.warning(
                    "A file name alone cannot reliably identify malware. Names can be changed or copied. "
                    "Upload the file or provide its SHA-256 hash to check the exact file."
                )

    show_investigation_result()

elif page == "Investigation history":
    render_gtr_page_hero(
        "GTR / INVESTIGATION HISTORY",
        "Your recent",
        "investigations.",
        "Review the checks performed in this browser session, see any dark-web signal keys, and export a simple activity record.",
        "📋🔎",
        ("Session-only history", "Dark-web signal keys", "Exportable record"),
    )
    st.markdown(
        '<div class="gtr-history-note"><strong>Privacy:</strong> This history is held only in the current browser session. It is not a permanent case database. Message review text is not saved; only its assessment and dark-web signal keys are retained.</div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<style>'
        '.gtr-history-note{margin:8px 0 14px;padding:12px 15px;border:1px solid #C9DCEB;border-left:5px solid #2A83B6;'
        'border-radius:12px;background:linear-gradient(100deg,#EDF6FC,#FFFFFF);color:#3B596E;font-size:12px;line-height:1.5;}'
        '.gtr-history-card{padding:15px 17px;border:1px solid #D4E2EA;border-top:4px solid #EFA333;border-radius:15px;'
        'background:linear-gradient(145deg,#FFFFFF,#F5F9FC);box-shadow:0 8px 20px rgba(20,51,74,.07);margin:10px 0 14px;}'
        '.gtr-history-card strong{display:block;color:#173F5C;font-size:14px;font-weight:950;margin-bottom:4px;}'
        '.gtr-history-card span{color:#4B6273;font-size:12px;line-height:1.45;}'
        '.gtr-history-table-title{color:#173D5A;font-size:17px;font-weight:950;margin:18px 0 8px;}'
        'div[data-testid="stDataFrame"]{border:1px solid #D4E2EA;border-radius:13px;overflow:hidden;}'
        'div[data-testid="stDownloadButton"] button{min-height:44px;border-radius:999px!important;'
        'border:1px solid #F0C15C!important;background:linear-gradient(105deg,#F4AD2F,#FFD56A)!important;'
        'color:#163550!important;font-weight:900!important;}'
        '</style>',
        unsafe_allow_html=True,
    )
    history_rows = []
    dark_web_rows = []
    for original in st.session_state.history:
        item = dict(original)
        item_type = str(item.get("type") or "").lower()
        if "dark_web_status" in item:
            dark_status = str(item.get("dark_web_status") or "Not assessed")
            dark_keys = str(item.get("dark_web_keys") or "")
        elif item_type in ("url", "domain", "file", "hash", "message"):
            dark = assess_dark_web_indicators(str(item.get("indicator") or ""))
            dark_status = dark["status"]
            dark_keys = ", ".join(dark["signal_keys"])
        else:
            dark_status = "Not assessed from this indicator type"
            dark_keys = ""
        item["dark_web_status"] = dark_status
        item["dark_web_keys"] = dark_keys
        history_rows.append(item)
        if dark_keys or dark_status == "DARK-WEB TERM MENTIONED — NO STRONG INDICATOR":
            dark_web_rows.append(item)

    if dark_web_rows:
        st.markdown(
            '<div class="gtr-history-card"><strong>🚨 Dark Web indicators and mentions recorded in this session</strong>'
            '<span>' + str(len(dark_web_rows)) + ' record(s) contain one or more possible indicators. Review the keys below; these are text/indicator clues, not proof of a dark-web listing.</span></div>',
            unsafe_allow_html=True,
        )
        dark_df = pd.DataFrame([
            {
                "Indicator": item.get("indicator", ""),
                "Type": item.get("type", ""),
                "Dark-web status": item.get("dark_web_status", ""),
                "Signal keys": item.get("dark_web_keys", ""),
                "Time (UTC)": item.get("time", ""),
            }
            for item in dark_web_rows
        ])
        st.dataframe(dark_df, use_container_width=True, hide_index=True)
    else:
        st.markdown(
            '<div class="gtr-history-card"><strong>🔎 No dark-web signal keys or mentions recorded in this session</strong>'
            '<span>GTR checks for observable clues such as .onion addresses, stolen credentials offered for sale, database dumps, ransomware leak-site claims, access-broker adverts and infostealer logs. No live dark-web feed is connected.</span></div>',
            unsafe_allow_html=True,
        )

    with st.expander("What situations can trigger a Dark Web alert?"):
        render_dark_web_watch_guide()

    if history_rows:
        df = pd.DataFrame(history_rows)
        preferred = ["time", "indicator", "type", "assessment", "score", "dark_web_status", "dark_web_keys"]
        columns = [name for name in preferred if name in df.columns]
        df = df[columns]
        st.markdown('<div class="gtr-history-table-title">Your investigation activity</div>', unsafe_allow_html=True)
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.download_button(
            "⬇️  Download investigation history (CSV)",
            df.to_csv(index=False).encode("utf-8"),
            "gtr-history.csv",
            "text/csv",
            use_container_width=True,
        )
    else:
        st.markdown(
            '<div class="gtr-history-card"><strong>No investigations in this session yet</strong>'
            '<span>Start by checking a link, message or file. Your activity will appear here while this browser session remains active.</span></div>',
            unsafe_allow_html=True,
        )
        action_cols = st.columns(3)
        with action_cols[0]:
            if st.button("🔗  Check a link", use_container_width=True, key="history_start_link"):
                navigate_to("Check a link")
                st.rerun()
        with action_cols[1]:
            if st.button("💬  Check a message", use_container_width=True, key="history_start_message"):
                navigate_to("Check a message")
                st.rerun()
        with action_cols[2]:
            if st.button("📁  Check a file", use_container_width=True, key="history_start_file"):
                navigate_to("Check a file")
                st.rerun()

elif page == "Session watchlist":
    st.markdown('<div class="hero-title">Your session watchlist</div>', unsafe_allow_html=True)
    st.caption("This list is held only in the current browser session. It is not a permanent database and does not recheck indicators automatically.")
    if st.session_state.watchlist:
        watch_df = pd.DataFrame(st.session_state.watchlist)
        st.dataframe(watch_df, use_container_width=True, hide_index=True)
        st.download_button("Export watchlist (CSV)", watch_df.to_csv(index=False).encode("utf-8"), "gtr-session-watchlist.csv", "text/csv")
        labels = [f"{i + 1}. {item.get('indicator', '')} ({item.get('type', '')})" for i, item in enumerate(st.session_state.watchlist)]
        selected_label = st.selectbox("Remove an indicator", labels, key="watchlist_remove_select")
        if st.button("Remove selected indicator", key="watchlist_remove_button"):
            st.session_state.watchlist.pop(labels.index(selected_label))
            st.rerun()
        if st.button("Clear entire session watchlist", key="watchlist_clear_button"):
            st.session_state.watchlist = []
            st.rerun()
    else:
        st.info("Your watchlist is empty. Run an investigation and select “Add indicator to session watchlist” in its report.")

elif page == "Intelligence sources":
    st.markdown('<div class="hero-title">Where GTR gets its information</div>', unsafe_allow_html=True)
    st.write("GTR brings together several independent sources. Each has different coverage, update frequency and limitations.")
    for name, desc, url in [
        ("URLhaus", "Malicious URL intelligence", "https://urlhaus.abuse.ch/"),
        ("ThreatFox", "Malware-related indicators of compromise", "https://threatfox.abuse.ch/"),
        ("AbuseIPDB", "Community-reported IP abuse", "https://www.abuseipdb.com/"),
        ("VirusTotal", "Multi-engine file, URL and domain reputation", "https://www.virustotal.com/"),
        ("MalwareBazaar", "Known malware sample hashes and malware-family signatures", "https://bazaar.abuse.ch/"),
        ("RDAP", "Internet number-resource registration records", "https://rdap.org/"),
        ("RIPEstat", "Routing prefix and ASN information; commercial use requires prior contact with RIPE NCC", "https://stat.ripe.net/"),
        ("CISA KEV", "Known Exploited Vulnerabilities catalogue", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
        ("FIRST EPSS", "Daily probability estimates for vulnerability exploitation prioritisation", "https://www.first.org/epss/"),
        ("Cloudflare DNS over HTTPS", "Public DNS record context for domain investigations", "https://developers.cloudflare.com/1.1.1.1/"),
        ("urlscan.io", "Optional user-submitted unlisted website sandbox analysis", "https://urlscan.io/")
    ]:
        with st.container(border=True):
            st.subheader(name)
            st.write(desc)
            st.link_button("Visit source", url)

elif page == "Plans & billing":
    render_subscription_portal(
        google_email,
        st.secrets,
        subscription_info=subscription_info,
        locked=False,
        lookup_error=subscription_lookup_error,
    )

elif page == "Owner Control Centre" and access_role == "owner":
    st.markdown('<div class="hero-kicker">GTR / OWNER TOOLS</div><div class="hero-title">Owner Control Centre</div>', unsafe_allow_html=True)
    st.success("You are signed in with the designated owner account. Your investigations are unlimited.")
    st.markdown("### International payment enquiries")
    st.caption(
        "Review customer requests, contact them manually, and update the enquiry status. "
        "Changing a status does not create a payment or unlock paid features."
    )
    try:
        international_requests = list_payment_requests(st.secrets, limit=50)
        if not international_requests:
            st.info("No international payment enquiries have been submitted yet.")
        else:
            new_count = sum(1 for item in international_requests if item.get("status") == "new")
            metric_left, metric_right = st.columns(2)
            metric_left.metric("Recent enquiries", len(international_requests))
            metric_right.metric("New enquiries", new_count)
            status_labels = {
                "new": "New — needs review",
                "payment_details_sent": "Payment details sent",
                "paid": "Payment received (manually verified)",
                "closed": "Closed",
            }
            for request_row in international_requests:
                request_id = str(request_row.get("id") or "")
                customer_email = str(request_row.get("user_email") or "")
                plan_label = "GTR Personal" if request_row.get("plan_key") == "personal" else "GTR Business"
                current_status = str(request_row.get("status") or "new")
                heading = (
                    customer_email + " · " + str(request_row.get("country") or "Country not supplied")
                    + " · " + plan_label + " · " + status_labels.get(current_status, current_status)
                )
                with st.expander(heading):
                    st.write("**Customer email:** " + customer_email)
                    st.write("**Country / region:** " + str(request_row.get("country") or "Not supplied"))
                    st.write("**Requested plan:** " + plan_label)
                    st.write("**Submitted:** " + str(request_row.get("created_at") or "Not supplied"))
                    if request_row.get("note"):
                        st.write("**Customer note:** " + str(request_row.get("note")))
                    new_status = st.selectbox(
                        "Enquiry status",
                        options=["new", "payment_details_sent", "paid", "closed"],
                        index=["new", "payment_details_sent", "paid", "closed"].index(
                            current_status if current_status in ("new", "payment_details_sent", "paid", "closed") else "new"
                        ),
                        format_func=lambda value: status_labels[value],
                        key="gtr_intl_status_" + request_id,
                    )
                    if st.button(
                        "Save enquiry status",
                        key="gtr_intl_save_" + request_id,
                        use_container_width=True,
                    ):
                        try:
                            if update_payment_request_status(st.secrets, request_id, new_status):
                                st.success("Enquiry status updated.")
                                st.rerun()
                            else:
                                st.error("GTR could not confirm the status update.")
                        except InternationalPaymentRequestError as exc:
                            st.error(str(exc))
                    st.caption(
                        "To send details, email the customer at the address above. Mark 'Payment received' "
                        "only after checking your bank/payment provider. This enquiry status does not grant access."
                    )
    except InternationalPaymentRequestError:
        st.warning(
            "The international enquiry inbox is not available yet. Run "
            "database/international_payment_requests.sql in the GTR India Supabase project."
        )
    st.divider()
    st.markdown("### Threat email alerts")
    if email_alerts_configured(alert_settings):
        st.success("Automatic red-threat email alerts are configured.")
        st.caption("Alerts go only to the signed-in user's verified Google email.")
    else:
        st.warning("Email alert delivery is not configured. Red findings will still appear inside GTR.")
        st.write("Configure a Resend sending-only API key and a sender address from your verified sending domain in Streamlit Secrets.")
        st.code(
            """[alerts]
enabled = true
resend_api_key = "re_YOUR_SENDING_ONLY_KEY"
from_email = "GTR Alerts <alerts@your-verified-domain.com>" """.strip(),
            language="toml"
        )
    st.markdown("### Optional website sandbox")
    if urlscan_configured(st.secrets.get("urlscan", {})):
        st.success("urlscan.io API key is configured. URL submissions remain manual and require user consent.")
    else:
        st.warning("urlscan.io is not configured. Other available GTR features continue without it.")
        st.code('[urlscan]\napi_key = "YOUR_URLSCAN_API_KEY"', language="toml")
    st.markdown("### Public beta access")
    public_registration = gtr_access_settings.get("public_registration") is True
    if public_registration:
        st.success("Public Google registration is ENABLED. Any Google account with a verified email can access GTR, subject to the daily quota.")
    else:
        st.warning("Public Google registration is OFF. Only you and emails in the approved-user list can access GTR.")
    st.code(
        '[gtr_access]\n'
        'owner_email = "YOUR_OWNER_GOOGLE_EMAIL"\n'
        'allowed_emails = []\n'
        'public_registration = true',
        language="toml"
    )
    st.caption("Set public_registration = true to let verified Google accounts enter the public beta. Visitors can view the public landing page and prices without signing in; investigation requests remain fail-closed until all Supabase migrations and the service-role key are verified.")
    st.markdown("### Public beta safeguards")
    if rate_limit_configured(daily_limit_settings):
        st.success("Supabase daily quota credentials are present.")
        st.caption("Before enabling investigations, run database/supabase_daily_quota.sql, database/public_beta_attempt_limit.sql and database/per_tool_free_entitlements.sql in that order.")
    else:
        st.warning("Supabase daily quota is not configured. Visitors can still browse GTR and view prices, but investigation requests will be blocked until the server-side connection is valid.")
    st.caption("After all migrations: one successful lifetime free check per tool per verified Google account; up to five check attempts per account per India day and 100 attempts across the public beta per India day. Daily attempt caps do not reset the one-time trial.")
    st.markdown("### Account permissions")
    st.write("**Owner account:** " + google_email)
    approved_users = approved_email_list(gtr_access_settings)
    st.metric("Approved users", len(approved_users))
    if approved_users:
        st.dataframe(
            pd.DataFrame({"Approved Google email": approved_users}),
            use_container_width=True,
            hide_index=True
        )
    else:
        if public_registration:
            st.info("No manually approved users. Public registration is enabled for verified Google accounts.")
        else:
            st.info("No additional users are approved. At present, only the owner can access GTR.")
    st.markdown("### Add or remove an approved user")
    st.write(
        "For this prototype, manage the approved-user list in Streamlit Secrets. "
        "Open Streamlit Community Cloud → Manage app → Settings → Secrets. "
        "Edit the [gtr_access] section and save. Changes take effect after the app reloads."
    )
    st.code(
        '[gtr_access]\n'
        'owner_email = "YOUR_OWNER_GOOGLE_EMAIL"\n'
        'allowed_emails = [\n'
        '    "approved.person@example.com"\n'
        ']',
        language="toml"
    )
    st.warning(
        "Only add email addresses you trust. Approved users can investigate and view their own "
        "session history, but cannot open this owner-only control page or change access settings."
    )
    st.markdown("### Owner responsibilities")
    st.markdown(
        "- Keep the Google OAuth client secret and cookie secret private.\n"
        "- Remove an approved email from the allowlist when access is no longer needed.\n"
        "- Review provider usage and API terms; sign-in does not prevent quota abuse by an approved user."
    )


elif page == "Report fraud & get help":
    show_brand_lockup(size=70)
    st.markdown(
        textwrap.dedent("""\
        <style>
        .gtr-help-hero{position:relative;isolation:isolate;display:grid;grid-template-columns:minmax(0,1fr) 145px;
          gap:18px;align-items:center;overflow:hidden;margin:8px 0 15px;padding:24px 27px;
          border:1px solid #174B70;border-left:6px solid #F29A2E;border-radius:21px;
          background:radial-gradient(circle at 92% 22%,rgba(0,188,234,.26),transparent 28%),
          radial-gradient(circle at 4% 110%,rgba(244,145,37,.24),transparent 25%),
          linear-gradient(112deg,#061D39 0%,#0B3158 58%,#073C56 100%);
          box-shadow:0 13px 30px rgba(10,39,65,.18);}
        .gtr-help-hero:after{content:"";position:absolute;z-index:-1;right:170px;bottom:-72px;width:300px;height:105px;
          border-top:3px solid rgba(43,214,147,.72);border-radius:50%;transform:rotate(-7deg);
          box-shadow:0 -9px 0 -6px rgba(255,174,45,.85);}
        .gtr-help-kicker{color:#FFD178;font-size:10px;font-weight:950;letter-spacing:2px;margin-bottom:8px;}
        .gtr-help-title{color:#FFFFFF;font-size:clamp(28px,3vw,42px);font-weight:950;line-height:1.1;letter-spacing:-.8px;}
        .gtr-help-title span{color:#FFD05B;}
        .gtr-help-subtitle{margin-top:8px;color:#E4F0F8;font-size:14px;line-height:1.5;font-weight:550;max-width:950px;}
        .gtr-help-tags{display:flex;flex-wrap:wrap;gap:8px;margin-top:13px;}
        .gtr-help-tags span{padding:6px 10px;border:1px solid rgba(230,244,252,.27);border-radius:999px;
          background:rgba(255,255,255,.09);color:#F6FAFD;font-size:10px;font-weight:850;}
        .gtr-help-hero-art{display:flex;align-items:center;justify-content:center;font-size:82px;filter:drop-shadow(0 8px 16px rgba(0,0,0,.30));}
        .gtr-help-urgent{position:relative;display:flex;align-items:center;gap:16px;margin:10px 0;padding:16px 19px;
          border-radius:16px;border:1px solid transparent;box-shadow:0 6px 16px rgba(17,47,69,.075);}
        .gtr-help-urgent.financial{background:linear-gradient(105deg,#FFF0DB,#FFF9EF);border-color:#EEC78F;border-left:6px solid #E36C25;}
        .gtr-help-urgent.emergency{background:linear-gradient(105deg,#E8F5ED,#F5FBF6);border-color:#B9D9C4;border-left:6px solid #27834E;}
        .gtr-help-urgent-icon{flex:0 0 48px;width:48px;height:48px;display:flex;align-items:center;justify-content:center;
          border-radius:15px;background:rgba(255,255,255,.72);border:1px solid rgba(255,255,255,.92);font-size:27px;}
        .gtr-help-urgent-copy{min-width:0;flex:1;color:#354D5C;font-size:13px;line-height:1.5;}
        .gtr-help-urgent-copy strong{display:block;color:#183B58;font-size:16px;font-weight:950;margin-bottom:4px;}
        .gtr-help-urgent.financial .gtr-help-urgent-copy b{color:#B63B1D;}
        .gtr-help-urgent.emergency .gtr-help-urgent-copy b{color:#17683F;}
        .gtr-help-section-title{display:flex;align-items:center;gap:12px;margin:22px 0 10px;padding:11px 16px;
          border-radius:14px;background:linear-gradient(105deg,#071F3C 0%,#124E78 72%,#0C5360 100%);
          border:1px solid #2A688A;box-shadow:0 7px 17px rgba(18,49,76,.13);}
        .gtr-help-section-number{flex:0 0 35px;width:35px;height:35px;display:flex;align-items:center;justify-content:center;
          border-radius:50%;background:linear-gradient(145deg,#FFD85D,#F49A22);color:#153650;font-size:18px;font-weight:1000;
          box-shadow:0 3px 8px rgba(0,0,0,.16);}
        .gtr-help-section-heading{color:#FFFFFF;font-size:16px;font-weight:900;line-height:1.3;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-help-card-marker){
          position:relative;margin:0 0 13px;padding:17px 18px 15px!important;border:1px solid #D6E3EA!important;
          border-left:5px solid #347EAA!important;border-radius:16px!important;
          background:linear-gradient(145deg,#FFFFFF 0%,#F6F9FB 100%)!important;
          box-shadow:0 8px 20px rgba(20,51,74,.075)!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-help-card-marker) [data-testid="stMarkdownContainer"] p{
          color:#3A5262!important;font-size:14px!important;line-height:1.55!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-help-card-marker) [data-testid="stMarkdownContainer"] strong{
          color:#173F5C!important;font-weight:850!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-help-card-marker) [data-testid="stLinkButton"] a{
          min-height:43px!important;border-radius:999px!important;background:linear-gradient(105deg,#F6B63D,#FFD56F)!important;
          border:1px solid #F0C15A!important;color:#17364E!important;font-size:13px!important;font-weight:900!important;
          box-shadow:0 5px 13px rgba(155,107,29,.14)!important;}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-help-card-marker) [data-testid="stLinkButton"] a:hover{
          filter:brightness(1.04);transform:translateY(-1px);}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-help-card-marker) hr{border-color:#DDE7EC!important;margin:14px 0!important;}
        .gtr-help-final-note{margin-top:16px;padding:16px 18px;border:1px solid #D5E1E8;border-left:5px solid #E89A2E;
          border-radius:15px;background:linear-gradient(105deg,#FFF7E9,#F3F8FB);color:#405969;font-size:13px;line-height:1.55;}
        .gtr-help-final-note strong{color:#1C4968;}
        @media(max-width:800px){.gtr-help-hero{grid-template-columns:1fr;padding:19px;}.gtr-help-hero-art{display:none;}
          .gtr-help-title{font-size:29px;}.gtr-help-urgent{align-items:flex-start;gap:11px;padding:13px;}
          .gtr-help-urgent-icon{width:40px;height:40px;flex-basis:40px;font-size:22px;}
          .gtr-help-section-heading{font-size:14px;}
          div[data-testid="stVerticalBlockBorderWrapper"]:has(.gtr-help-card-marker){padding:13px!important;}}
        </style>
        <section class="gtr-help-hero">
          <div>
            <div class="gtr-help-kicker">GTR / INDIA FRAUD REPORTING & SUPPORT</div>
            <div class="gtr-help-title">Report fraud & <span>get help.</span></div>
            <div class="gtr-help-subtitle">Find the right official channel for cyber fraud, suspicious messages, identity theft, banking disputes and consumer complaints. GTR guides you — it does not file complaints on your behalf.</div>
            <div class="gtr-help-tags"><span>🇮🇳 OFFICIAL INDIAN CHANNELS</span><span>🧭 STEP-BY-STEP GUIDANCE</span><span>🛡️ PRACTICAL NEXT STEPS</span></div>
          </div>
          <div class="gtr-help-hero-art" aria-hidden="true">🚨🛡️</div>
        </section>
        """),
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="gtr-help-urgent financial"><div class="gtr-help-urgent-icon" aria-hidden="true">💳</div>'
        '<div class="gtr-help-urgent-copy"><strong>Money has just been taken from your bank, card, wallet or UPI account?</strong>'
        '<div><b>Call 1930 immediately</b> and contact your bank/payment app using its official app or website. '
        'Fast reporting may help the authorities and financial institutions take action before funds move further. '
        'Do not wait to finish reading this page.</div></div></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="gtr-help-urgent emergency"><div class="gtr-help-urgent-icon" aria-hidden="true">🚨</div>'
        '<div class="gtr-help-urgent-copy"><strong>Immediate physical danger or a threat happening now?</strong>'
        '<div>Call <b>112</b> for emergency assistance. For online financial fraud, also report through 1930.</div>'
        '</div></div>',
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="gtr-help-section-title"><span class="gtr-help-section-number">1</span>'
        + '<span class="gtr-help-section-heading">Money stolen, UPI fraud, card fraud or online banking fraud</span></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.markdown("**Call 1930 — National Cyber Financial Fraud Helpline**")
        st.write(
            "Call as soon as you notice an unauthorised transfer, fake investment payment, QR-code scam, "
            "remote-access scam or other online financial loss. Mumbai Police says its 1930 cyber helpline "
            "operates 24×7 for cyber-fraud complaints. The number is also the national financial cyber-fraud helpline."
        )
        st.link_button("Open National Cyber Crime Reporting Portal", "https://www.cybercrime.gov.in/", use_container_width=True)
        st.caption(
            "After calling, follow the instructions and acknowledgement sent to you. Complete the online complaint "
            "promptly and save the acknowledgement number so you can track it."
        )
        st.divider()
        st.markdown("**Contact your bank or payment provider immediately**")
        st.write(
            "Use the phone number printed on your card or the bank's official app/website—not a number supplied "
            "by the caller or in a suspicious message. Report the transaction, ask the bank to block or secure "
            "the affected card/account/UPI access, and request a complaint/reference number."
        )
        st.markdown("**Keep these details ready:**")
        st.write(
            "Transaction date and time, amount, bank or wallet name, UPI ID or beneficiary details, "
            "UTR/transaction reference, screenshots, phone number, website address and relevant messages."
        )
        st.divider()
        st.markdown("**UPI payment dispute or failed transaction**")
        st.write(
            "For a payment that is pending, failed, duplicated or debited but not received, open the UPI app "
            "you used, go to transaction history, select the transaction and choose Help / Raise complaint. "
            "NPCI's MyUPI support can also help users raise and track UPI transaction complaints through "
            "participating bank or UPI-app journeys. If you were tricked into paying a fraudster, report to 1930 as well."
        )
        st.link_button("NPCI MyUPI — UPI help and transaction complaints", "https://www.npci.org.in/product/myupi.html", use_container_width=True)
        st.caption("BHIM app users: BHIM lists 1800 120 1740 for BHIM-specific queries and complaints. Other UPI-app users should contact their own app and bank.")
        st.link_button("BHIM official help and FAQs", "https://www.bhimupi.org.in/faq-s.html", use_container_width=True)

    st.markdown(
        '<div class="gtr-help-section-title"><span class="gtr-help-section-number">2</span>'
        + '<span class="gtr-help-section-heading">Hacking, identity theft, impersonation, cyberstalking or online harassment</span></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.write(
            "Use the National Cyber Crime Reporting Portal for non-financial cybercrime such as account hacking, "
            "identity misuse, impersonation, social-media abuse, cyberstalking, threats, extortion and other online offences. "
            "Choose the closest complaint category and provide an accurate account of what happened."
        )
        st.link_button("Report a cybercrime online", "https://www.cybercrime.gov.in/", use_container_width=True)
        st.write(
            "For suspected phone numbers, WhatsApp/Telegram handles, email IDs, SMS headers, social-media profiles "
            "or website URLs used in attempted cybercrime, use the portal's separate suspect-reporting facility. "
            "This is for reporting suspicious identifiers; it does not replace a victim complaint if you have suffered a loss."
        )
        st.link_button("Report a suspicious phone number, email, handle or website", "https://cybercrime.gov.in/Webform/cyber_suspect.aspx", use_container_width=True)
        st.caption("The portal has dedicated routes for women/children-related cybercrime. For an immediate threat to personal safety, call 112 or go to the nearest police station.")

    st.markdown(
        '<div class="gtr-help-section-title"><span class="gtr-help-section-number">3</span>'
        + '<span class="gtr-help-section-heading">Suspicious calls, SMS messages or WhatsApp messages</span></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.markdown("**DoT Chakshu — report a suspected fraudulent communication**")
        st.write(
            "Use Chakshu on the Sanchar Saathi portal to report a suspicious call, SMS or WhatsApp message "
            "that appears to be a scam—for example fake KYC updates, bank or electricity disconnection threats, "
            "government-official impersonation, fake relatives asking for money or other fraudulent messages. "
            "The facility is intended for suspected communications received within the last 30 days."
        )
        st.link_button("Open Sanchar Saathi — choose Chakshu", "https://sancharsaathi.gov.in/", use_container_width=True)
        st.caption("Important: if you have already lost money or become a cybercrime victim, use 1930 and cybercrime.gov.in too. Chakshu is not a substitute for a financial-fraud complaint.")
        st.divider()
        st.markdown("**TRAI — unwanted promotional calls and SMS (spam/UCC)**")
        st.write(
            "For unsolicited commercial or promotional calls/messages, report to your telecom service provider "
            "by calling or sending an SMS to 1909, or use the TRAI DND route. Keep the sender number/header, "
            "date and message details. This channel is for spam/UCC reporting; it is not the main channel for money stolen by a scam."
        )
        st.link_button("TRAI — how to complain or report spam", "https://trai.gov.in/complain-or-report-against-ucc", use_container_width=True)

    st.markdown(
        '<div class="gtr-help-section-title"><span class="gtr-help-section-number">4</span>'
        + '<span class="gtr-help-section-heading">Lost phone, suspicious SIM or mobile connections in your name</span></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.markdown("**Block a lost or stolen mobile handset**")
        st.write(
            "Use the Department of Telecommunications' CEIR service through Sanchar Saathi to request blocking "
            "of a lost/stolen handset using the required device and police-report details. Contact your mobile "
            "operator as well to block the SIM."
        )
        st.link_button("CEIR — block a lost or stolen phone", "https://ceir.sancharsaathi.gov.in/", use_container_width=True)
        st.divider()
        st.markdown("**Check mobile connections issued in your name**")
        st.write("Use TAFCOP to review mobile connections associated with your identity and report connections you did not take.")
        st.link_button("TAFCOP — know your mobile connections", "https://tafcop.sancharsaathi.gov.in/telecomUser/", use_container_width=True)

    st.markdown(
        '<div class="gtr-help-section-title"><span class="gtr-help-section-number">5</span>'
        + '<span class="gtr-help-section-heading">Online shopping, e-commerce, delivery or consumer-service complaints</span></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.write(
            "For a seller, marketplace, delivery, refund, misleading advertisement or consumer-service dispute, "
            "first raise a written complaint with the company and keep its ticket/reference number. If unresolved, "
            "contact the Government of India's National Consumer Helpline."
        )
        st.markdown("**Call 1915 or 1800 11 4000**")
        st.caption("National Consumer Helpline call support: 8:00 AM–8:00 PM, daily except national holidays.")
        st.markdown("**WhatsApp: 88000 01915**")
        st.link_button("National Consumer Helpline — register or track a grievance", "https://www.consumerhelpline.gov.in/public/contact", use_container_width=True)

    st.markdown(
        '<div class="gtr-help-section-title"><span class="gtr-help-section-number">6</span>'
        + '<span class="gtr-help-section-heading">Bank, credit-card, NBFC or payment-service complaint</span></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.write(
            "First submit a written complaint to the bank or regulated financial institution and keep its "
            "acknowledgement. If it does not reply within 30 days, or you are dissatisfied with its response, "
            "you may be able to approach the RBI Ombudsman under the current 2026 scheme, subject to eligibility."
        )
        st.link_button("RBI Complaint Management System — file or track a complaint", "https://cms.rbi.org.in/", use_container_width=True)
        st.markdown("**RBI Contact Centre: 14448**")
        st.caption(
            "The 24×7 IVRS gives information and complaint-status assistance. Contact-centre personnel are available "
            "8:00 AM–10:00 PM, Monday–Saturday, except national holidays. 14448 does not itself register an Ombudsman complaint."
        )
        st.link_button("RBI — current Ombudsman scheme and complaint guidance", "https://m.rbi.org.in/commonman/english/scripts/FAQs.aspx?Id=3407", use_container_width=True)

    st.markdown(
        '<div class="gtr-help-section-title"><span class="gtr-help-section-number">7</span>'
        + '<span class="gtr-help-section-heading">Investment, stockbroker, mutual-fund or securities-market grievance</span></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.write(
            "First complain in writing to the listed company, stockbroker, investment adviser, mutual fund or "
            "other SEBI-regulated intermediary involved. If the issue is not resolved, eligible investors can "
            "lodge and track a complaint through SEBI's SCORES system."
        )
        st.link_button("SEBI SCORES — investor complaint portal", "https://scores.sebi.gov.in/", use_container_width=True)
        st.markdown("**SEBI Investor Helpline: 1800 22 7575 or 1800 266 7575**")
        st.caption("SCORES is for complaints within SEBI's jurisdiction, such as listed companies and SEBI-registered intermediaries. For money lost to an online scam, also report to 1930/cybercrime.gov.in.")

    st.markdown(
        '<div class="gtr-help-section-title"><span class="gtr-help-section-number">8</span>'
        + '<span class="gtr-help-section-heading">Insurance policy, claim, agent or intermediary grievance</span></div>',
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.write(
            "First write to the insurer's Grievance Redressal Officer and keep the dated acknowledgement and "
            "policy/claim papers. IRDAI says the insurer should resolve the grievance within 15 days. If it is "
            "unresolved after the prescribed period or you are unhappy with the response, escalate through Bima Bharosa."
        )
        st.markdown("**IRDAI helplines: 155255 or 1800 4254 732**")
        st.markdown("**Email: complaints@irdai.gov.in**")
        st.link_button("IRDAI Bima Bharosa — register and track an insurance grievance", "https://bimabharosa.irdai.gov.in/", use_container_width=True)
        st.warning("Bima Bharosa says it does not charge policyholders to register or resolve a complaint. Do not pay anyone or scan a QR code promising a claim payout.")

    st.markdown("### Before you submit a complaint")
    with st.container(border=True):
        st.markdown('<div class="gtr-help-card-marker"></div>', unsafe_allow_html=True)
        st.markdown(
            "- Save screenshots, emails, SMS messages, call details, website addresses and transaction receipts.\n"
            "- Record the date/time, amount, UTR/reference number, bank/app name and complaint numbers.\n"
            "- Do not delete evidence. Do not click the suspect link again or install an app requested by the caller.\n"
            "- Never share an OTP, UPI PIN, card PIN, CVV, password or screen-sharing access with a caller or recovery agent.\n"
            "- Use only the official portals linked on this page. Be alert to fake 'money recovery' agents who demand an advance fee."
        )
    st.markdown(
        '<div class="gtr-help-final-note"><strong>Important:</strong> This page is an information guide, not a police, bank, regulator or legal service. '
        'GTR cannot freeze a transaction, recover money, register a complaint for you or guarantee an outcome. '
        'Always verify the correct procedure on the official authority\'s website.</div>',
        unsafe_allow_html=True,
    )
    st.caption("Official contact routes checked on 30 December 2026. Availability, eligibility and procedures may change; use the linked authority's current instructions.")

elif page == "Privacy & safe use":
    st.markdown('<div class="hero-title">Privacy & safe use</div>', unsafe_allow_html=True)
    st.caption("GTR public-beta information notice · Last reviewed: 27 December 2026")
    st.warning("GTR is an early defensive information tool. Do not use it to submit confidential, highly sensitive or private access information.")
    st.markdown("### Information GTR receives")
    st.markdown(
        "- **Google sign-in:** your verified Google email is used to identify your account. GTR does not receive or store your Google password.\n"
        "- **Daily allowance:** Supabase stores your email, the India calendar date and reservation/completion metadata so one account cannot repeatedly use the free daily allowance.\n"
        "- **Subscriptions:** if you purchase a GTR plan, Supabase stores your verified Google email, plan, Razorpay subscription ID/status and billing-cycle metadata. Razorpay processes payment details; GTR does not receive or store your card number or CVV.\n"
        "- **International payment enquiries:** if you submit a request, Supabase stores your verified Google email, country/region, requested plan, optional note, enquiry status and timestamps so the GTR operator can respond. Do not enter card or bank details, passwords or OTPs.\n"
        "- **Website and IP checks:** the address or IP you enter may be sent to relevant external security-information providers. Provider terms and retention practices also apply.\n"
        "- **File checks:** a selected file is temporarily processed by the GTR app server to calculate MD5, SHA-1 and SHA-256 hashes. The file contents are not sent to hash reputation providers and are not executed. The hashes are sent to the providers used for the lookup.\n"
        "- **Message checks:** pasted SMS, WhatsApp or email text is reviewed by GTR's simple warning-sign checker. It is not forwarded to the threat-intelligence providers. Do not paste OTPs, passwords, PINs or banking details.\n"
        "- **Personal exposure reports:** after explicit consent, the verified Google email is sent to LeakCheck Public API for the complimentary check. For paid reports, GTR may use Have I Been Pwned when its paid API key is configured; otherwise it uses LeakCheck Public API. The selected provider receives the email address. An optional name is used only to personalise recovery guidance and is not sent to either provider. GTR stores the free-report entitlement, purchased credit balance and Razorpay Payment Link reference; breach results remain in the browser session. LeakCheck returns source names and exposed-data categories, not leaked values or passwords.\n"
        "- **Website behaviour analysis:** only after a separate confirmation, GTR sends the link to urlscan.io for a remote browser visit. GTR requests an unlisted report, which is not private; anyone with its link may be able to view it.\n"
        "- **Session information:** recent checks and watchlists are held in the current session and are not a permanent case history."
    )
    st.markdown("### Third-party services")
    st.write("GTR uses Google for sign-in, Streamlit for hosting, Supabase for daily quota, subscription records and international payment enquiries, Razorpay for recurring subscription payments, and external security-information providers such as VirusTotal, Abuse.ch services, AbuseIPDB, Cloudflare DNS and (when configured and separately requested) urlscan.io. Their own privacy notices, security practices and retention rules apply.")
    st.markdown("### Retention and privacy requests")
    st.write("GTR's current public-beta database keeps daily quota records (account email, date and quota status). GTR does not yet provide self-service account deletion or a published fixed retention schedule for all platform/provider logs. Session history is temporary. For a privacy, correction or deletion request, contact the GTR operator at the owner email below. Requests may be subject to retention required for security or applicable law.")
    owner_contact = str(gtr_access_settings.get("owner_email") or "").strip()
    if owner_contact:
        st.write("**GTR privacy contact:** " + owner_contact)
    else:
        st.write("**GTR privacy contact:** contact the operator through the original GTR project channel.")
    st.markdown("### Safe and permitted use")
    st.markdown(
        "- Use GTR only for defensive awareness and checks you are authorised to make.\n"
        "- Do not use GTR to harass, identify, target or retaliate against people or organisations.\n"
        "- Do not treat a no-match result as proof that a site, file or message is safe.\n"
        "- GTR is not antivirus software, a browser blocker, a forensic service or an emergency response service.\n"
        "- Do not upload confidential business files, identity documents or other people's personal data."
    )
    st.markdown("### Important limitations")
    st.write("GTR checks selected external information sources and uses simple message warning patterns. Sources can be incomplete, delayed or wrong. Websites can change after a scan. Do not rely on GTR alone before making financial, legal or security decisions.")
    st.markdown("### If you think you have been scammed")
    st.write("Stop communicating with the sender, contact your bank or payment provider using a trusted channel, and preserve relevant evidence. For an urgent cyber-enabled financial fraud in India, contact your bank immediately and use the official National Cyber Crime Reporting Portal or helpline 1930.")
    st.caption("This notice describes the current public-beta implementation. It is not a legal opinion or a claim that GTR has completed a formal privacy or security compliance assessment.")

elif page == "About GTR":
    st.markdown('<div class="hero-title">See the Threat. Protect the Future.</div>', unsafe_allow_html=True)
    st.write(
        "Global Threat Radar (GTR) is a defensive cyber-intelligence project. "
        "Its purpose is to make useful threat information easier to understand and more accessible to individuals, researchers and organisations."
    )
    st.markdown("### Our principles")
    st.markdown(
        """
        - **Protect, don't retaliate:** GTR is designed for defensive research and awareness.
        - **Evidence, not assumptions:** show the source, date and confidence of important claims.
        - **Be honest about uncertainty:** no single feed can see every threat.
        - **Make cyber safety accessible:** explain technical findings in everyday language.
        """
    )
    st.warning(
        "GTR is not antivirus software or a law-enforcement tool. It does not prove that a device is compromised, "
        "identify the person behind an IP address or guarantee that a website or file is safe."
    )

st.divider()
st.caption("GTR · Global Threat Radar · Public beta · Defensive information only · Always verify important findings with the original source.")
