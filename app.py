import streamlit as st, pandas as pd
from datetime import datetime, timezone
from dotenv import load_dotenv
from threat_engine import investigate
from risk_engine import assess_risk
from ip_intelligence import fetch_ip_profile
from historical_intel import get_historical_ip_references
from relationship_graph import build_ip_relationship_graph, RANSOM_ISAC_URL

load_dotenv()
st.set_page_config(page_title="GTR | Global Threat Radar", page_icon="🛰️", layout="wide")
st.markdown("""
<style>
.stApp{background:#080e19;color:#e8effa}.block-container{max-width:1400px;padding-top:1.5rem}
[data-testid="stSidebar"]{background:#0c1625;border-right:1px solid #23334b}
.hero{font-size:34px;font-weight:850;color:#f3f7ff}.kicker{color:#52d8bd;font-size:11px;letter-spacing:2px;font-weight:800}
.card{background:linear-gradient(145deg,#14243a,#0e1929);border:1px solid #263b56;border-radius:13px;padding:17px;min-height:100px}
.label{font-size:10px;letter-spacing:1.3px;color:#96a9c2}.value{font-size:25px;font-weight:800;color:#f4f7fc;margin-top:7px}
div.stButton>button,div.stFormSubmitButton>button{background:#36c9a9;color:#06151b;border:0;border-radius:8px;font-weight:800}
</style>""", unsafe_allow_html=True)

if "history" not in st.session_state:
    st.session_state.history = []
if "last" not in st.session_state:
    st.session_state.last = None
if "last_profile" not in st.session_state:
    st.session_state.last_profile = None

def metric(label, value, foot):
    st.markdown(
        f'<div class="card"><div class="label">{label}</div><div class="value">{value}</div><small>{foot}</small></div>',
        unsafe_allow_html=True
    )

def show_historical_references(ip_address):
    records = get_historical_ip_references(ip_address)
    if not records:
        return

    st.markdown("### Historical Threat Research")
    st.caption("Curated historical reporting is separate from current feed lookups and live IP reputation.")
    for record in records:
        with st.container(border=True):
            st.markdown(f"**{record['campaign']}**")
            confidence = record["confidence"]
            if confidence == "Confirmed":
                st.success(f"Report confidence: {confidence}")
            else:
                st.warning(f"Report confidence: {confidence}")
            st.write(record["claim"])
            st.caption(f"Observed: {record['observed_period']} · Report published: {record['published_date']}")
            st.link_button("Read source report — " + record["source_name"], record["source_url"])
            st.caption(record["scope_note"])
    st.info(
        "Historical research may document infrastructure that is no longer active. "
        "A historical association does not establish current malicious activity, current control, or the physical location of an operator."
    )

def show_plain_language_graph_guide(ip_address):
    st.markdown("#### What does this mean? (Simple explanation)")
    with st.expander("Read the graph in everyday language", expanded=True):
        st.markdown(
            """
            - **IP address:** Like a street address for a device or server on the internet.
            - **Network / ASN:** The wider internet network that announces the IP address. It identifies a network provider, not the person using the server.
            - **Country (RU):** The country shown in the internet registry record. It does **not** prove where the server, criminal or operator was physically located.
            - **Earlier IP (89.19.223.121):** The report says it shared technical fingerprints with the later IP. The report considers a move between the two addresses probable.
            - **Solid line:** The source records this information as an observed fact or confirmed technical link.
            - **Dashed line:** The source presents this as a likely explanation, not a proven fact.
            """
        )

        if ip_address == "89.19.223.126":
            st.markdown(
                """
                **What the Emperador report says**
                - Researchers observed a Cobalt Strike teamserver and an open directory on this IP in October 2026.
                - The report says the directory contained Linux ransomware-kit files.
                - The interpretation that this was an Emperador staging kit is rated **probable** by the report, not confirmed.
                - GTR's current ThreatFox and AbuseIPDB checks found no current exact match. That does not cancel out the historical report and does not prove the IP is safe today.
                """
            )
        elif ip_address == "89.19.223.121":
            st.markdown(
                """
                **What the Emperador report says**
                - This is described as an earlier address with matching SSH and TLS fingerprints.
                - The report considers it probable that the teamserver moved to 89.19.223.126.
                - The report does not establish that this earlier IP hosted the ransomware kit.
                """
            )

        st.info(
            "In one sentence: this graph combines internet-network records with a dated security report; "
            "it is not a live map of the criminals or proof that the server is active now."
        )

def show_relationship_graph(ip_address, profile):
    st.markdown("### Infrastructure Relationship Graph")
    st.caption("A passive-evidence graph: network metadata and historical research are shown as separate relationship types.")
    dot = build_ip_relationship_graph(ip_address, profile)
    st.graphviz_chart(dot, use_container_width=True)
    st.markdown(
        '[Open the Ransom-ISAC source report](' + RANSOM_ISAC_URL + ')'
    )
    st.caption(
        "Legend: solid connections = registry/routing metadata or observations the report classifies as confirmed; "
        "dashed connections = probable assessment by the report author. The graph does not establish current activity, "
        "physical server location, or the identity of an operator."
    )

def show_ip_profile(profile):
    st.markdown("### IP Intelligence Profile")
    st.caption("Network registration and routing context — separate from threat reputation.")
    rdap = profile.get("rdap") or {}
    routing = profile.get("routing") or {}

    if rdap:
        st.markdown("**Registration record (RDAP)**")
        st.dataframe(
            pd.DataFrame([{"Field": key, "Value": value} for key, value in rdap.items()]),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No RDAP registration details were returned.")

    if routing:
        st.markdown("**Routing and ASN information (RIPEstat)**")
        st.dataframe(
            pd.DataFrame([{"Field": key, "Value": value} for key, value in routing.items()]),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No routing prefix or ASN details were returned.")

    st.markdown("**External ASN-level intelligence**")
    asn_links = profile.get("asn_links", [])
    if asn_links:
        cols = st.columns(min(2, len(asn_links)))
        for index, link in enumerate(asn_links):
            with cols[index % len(cols)]:
                st.link_button(link["name"], link["url"])
        st.caption("These pages describe the broader ASN/network. They do not establish reputation for this exact IP.")
    else:
        st.caption("No ASN-level links available for this address.")

    st.markdown("**Data sources**")
    for source in profile.get("sources", []):
        st.markdown(f'- [{source["name"]}]({source["url"]}) — {source["description"]}')

    for note in profile.get("notes", []):
        st.caption("• " + note)

with st.sidebar:
    st.markdown('<div class="kicker">GTR / CONTROL CENTRE</div>', unsafe_allow_html=True)
    st.title("🛰️ GTR")
    st.caption("GLOBAL THREAT RADAR")
    page = st.radio(
        "NAVIGATION",
        ["Overview", "Investigate IOC", "Investigation history", "Intelligence sources", "About GTR"]
    )
    st.divider()
    st.success("Prototype online")
    st.caption("Defensive intelligence only.")

if page == "Overview":
    st.markdown('<div class="kicker">GLOBAL CYBER INTELLIGENCE</div><div class="hero">Threat Operations</div>', unsafe_allow_html=True)
    st.write("Investigate suspicious indicators and review source-attributed evidence.")
    a, b, c, d = st.columns(4)
    with a:
        metric("CONNECTORS", "4", "URLhaus · ThreatFox · AbuseIPDB · VirusTotal")
    with b:
        metric("IOC TYPES", "4", "IP · Domain · URL · Hash")
    with c:
        metric("INVESTIGATIONS", len(st.session_state.history), "This session")
    with d:
        metric("MONITORING", "Planned", "Not active in MVP")
    st.write("")
    with st.form("quick"):
        q = st.text_input("Quick investigation", placeholder="IP, domain, URL or file hash")
        go = st.form_submit_button("Investigate", use_container_width=True)
    if go:
        st.session_state.query = q
        st.rerun()
    st.info("Global threat map, ransomware tracking and live monitoring are planned modules. This MVP does not invent live incidents or attack locations.")

elif page == "Investigate IOC":
    st.markdown('<div class="kicker">INDICATOR ANALYSIS</div><div class="hero">Investigate an Indicator</div>', unsafe_allow_html=True)
    with st.form("lookup"):
        indicator = st.text_input(
            "IP address, domain, URL or MD5/SHA1/SHA256 hash",
            value=st.session_state.pop("query", ""),
            placeholder="Enter indicator"
        )
        submitted = st.form_submit_button("Run investigation", use_container_width=True)

    if submitted and indicator.strip():
        with st.spinner("Querying available threat-intelligence sources..."):
            result = investigate(indicator.strip())
            score = assess_risk(result)
            st.session_state.last = (result, score)
            st.session_state.last_profile = None
            st.session_state.history.insert(0, {
                "indicator": result["indicator"],
                "type": result["type"],
                "assessment": score["label"],
                "score": score["score"],
                "time": datetime.now(timezone.utc).isoformat()
            })
            if result["type"] == "ip":
                with st.spinner("Retrieving IP registration and routing profile..."):
                    st.session_state.last_profile = fetch_ip_profile(result["indicator"])

    if submitted and not indicator.strip():
        st.warning("Enter an indicator.")

    if st.session_state.last:
        result, score = st.session_state.last
        a, b, c = st.columns(3)
        with a:
            metric("TYPE", result["type"].upper(), result["indicator"])
        with b:
            metric("ASSESSMENT", score["label"], score["confidence"] + " confidence")
        with c:
            metric("RISK SCORE", str(score["score"]) + "/100", "Preliminary triage only")

        st.subheader("Source evidence")
        if result["findings"]:
            st.dataframe(pd.DataFrame(result["findings"]), use_container_width=True, hide_index=True)
        else:
            st.info("No usable source response. This is not evidence the indicator is safe.")
        for note in result["notes"]:
            st.caption("• " + note)

        if result["type"] == "ip":
            st.divider()
            if st.session_state.last_profile:
                show_ip_profile(st.session_state.last_profile)
            else:
                st.info("IP registration and routing profile is not available.")
            show_historical_references(result["indicator"])
            st.divider()
            show_relationship_graph(result["indicator"], st.session_state.last_profile or {})

elif page == "Investigation history":
    st.markdown('<div class="hero">Investigation History</div>', unsafe_allow_html=True)
    if st.session_state.history:
        df = pd.DataFrame(st.session_state.history)
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.download_button("Export CSV", df.to_csv(index=False).encode(), "gtr-history.csv", "text/csv")
    else:
        st.info("No investigations in this session.")

elif page == "Intelligence sources":
    st.markdown('<div class="hero">Intelligence Sources</div>', unsafe_allow_html=True)
    for name, desc, url in [
        ("URLhaus", "Malicious URL intelligence", "https://urlhaus.abuse.ch/"),
        ("ThreatFox", "Malware-related IOCs", "https://threatfox.abuse.ch/"),
        ("AbuseIPDB", "IP abuse reports; API key required", "https://www.abuseipdb.com/"),
        ("VirusTotal", "Multi-engine reputation; API key required", "https://www.virustotal.com/"),
        ("RDAP", "IP registration records", "https://rdap.org/"),
        ("RIPEstat", "Routing prefix and ASN data; commercial use requires prior contact", "https://stat.ripe.net/")
    ]:
        with st.container(border=True):
            st.subheader(name)
            st.write(desc)
            st.link_button("Open provider", url)

else:
    st.markdown('<div class="hero">See the Threat. Protect the Future.</div>', unsafe_allow_html=True)
    st.write("GTR is a defensive threat-intelligence aggregation prototype designed to make cyber safety information more accessible.")
    st.subheader("Public-benefit mission")
    st.write("Free basic checks, phishing awareness, support for small organisations and responsible reporting.")
    st.warning(
        "GTR is not antivirus software or a law-enforcement tool. A missing feed match does not prove an indicator is benign. "
        "RDAP country is not a precise server/operator location. RIPEstat commercial use requires prior contact with RIPE NCC."
    )
