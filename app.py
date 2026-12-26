import streamlit as st, pandas as pd
from datetime import datetime, timezone
from dotenv import load_dotenv
from threat_engine import investigate
from risk_engine import assess_risk
load_dotenv()
st.set_page_config(page_title="GTR | Global Threat Radar",page_icon="🛰️",layout="wide")
st.markdown("""
<style>
.stApp{background:#080e19;color:#e8effa}.block-container{max-width:1400px;padding-top:1.5rem}
[data-testid="stSidebar"]{background:#0c1625;border-right:1px solid #23334b}
.hero{font-size:34px;font-weight:850;color:#f3f7ff}.kicker{color:#52d8bd;font-size:11px;letter-spacing:2px;font-weight:800}
.card{background:linear-gradient(145deg,#14243a,#0e1929);border:1px solid #263b56;border-radius:13px;padding:17px;min-height:100px}
.label{font-size:10px;letter-spacing:1.3px;color:#96a9c2}.value{font-size:25px;font-weight:800;color:#f4f7fc;margin-top:7px}
div.stButton>button,div.stFormSubmitButton>button{background:#36c9a9;color:#06151b;border:0;border-radius:8px;font-weight:800}
</style>""",unsafe_allow_html=True)
if "history" not in st.session_state: st.session_state.history=[]
if "last" not in st.session_state: st.session_state.last=None
def metric(label,value,foot):
 st.markdown(f'<div class="card"><div class="label">{label}</div><div class="value">{value}</div><small>{foot}</small></div>',unsafe_allow_html=True)
with st.sidebar:
 st.markdown('<div class="kicker">GTR / CONTROL CENTRE</div>',unsafe_allow_html=True)
 st.title("🛰️ GTR")
 st.caption("GLOBAL THREAT RADAR")
 page=st.radio("NAVIGATION",["Overview","Investigate IOC","Investigation history","Intelligence sources","About GTR"])
 st.divider(); st.success("Prototype online"); st.caption("Defensive intelligence only.")
if page=="Overview":
 st.markdown('<div class="kicker">GLOBAL CYBER INTELLIGENCE</div><div class="hero">Threat Operations</div>',unsafe_allow_html=True)
 st.write("Investigate suspicious indicators and review source-attributed evidence.")
 a,b,c,d=st.columns(4)
 with a: metric("CONNECTORS","4","URLhaus · ThreatFox · AbuseIPDB · VirusTotal")
 with b: metric("IOC TYPES","4","IP · Domain · URL · Hash")
 with c: metric("INVESTIGATIONS",len(st.session_state.history),"This session")
 with d: metric("MONITORING","Planned","Not active in MVP")
 st.write("")
 with st.form("quick"):
  q=st.text_input("Quick investigation",placeholder="IP, domain, URL or file hash")
  go=st.form_submit_button("Investigate",use_container_width=True)
 if go:
  st.session_state.query=q
  st.session_state.page="Investigate IOC"
  st.rerun()
 st.info("Global threat map, ransomware tracking and live monitoring are planned modules. This MVP does not invent live incidents or attack locations.")
elif page=="Investigate IOC":
 st.markdown('<div class="kicker">INDICATOR ANALYSIS</div><div class="hero">Investigate an Indicator</div>',unsafe_allow_html=True)
 with st.form("lookup"):
  indicator=st.text_input("IP address, domain, URL or MD5/SHA1/SHA256 hash",value=st.session_state.pop("query",""),placeholder="Enter indicator")
  submitted=st.form_submit_button("Run investigation",use_container_width=True)
 if submitted and indicator.strip():
  with st.spinner("Querying available sources..."):
   r=investigate(indicator.strip()); score=assess_risk(r); st.session_state.last=(r,score)
   st.session_state.history.insert(0,{"indicator":r["indicator"],"type":r["type"],"assessment":score["label"],"score":score["score"],"time":datetime.now(timezone.utc).isoformat()})
 if submitted and not indicator.strip(): st.warning("Enter an indicator.")
 if st.session_state.last:
  r,s=st.session_state.last
  a,b,c=st.columns(3)
  with a: metric("TYPE",r["type"].upper(),r["indicator"])
  with b: metric("ASSESSMENT",s["label"],s["confidence"]+" confidence")
  with c: metric("RISK SCORE",str(s["score"])+"/100","Preliminary triage only")
  st.subheader("Source evidence")
  if r["findings"]: st.dataframe(pd.DataFrame(r["findings"]),use_container_width=True,hide_index=True)
  else: st.info("No usable source response. This is not evidence the indicator is safe.")
  for n in r["notes"]: st.caption("• "+n)
elif page=="Investigation history":
 st.markdown('<div class="hero">Investigation History</div>',unsafe_allow_html=True)
 if st.session_state.history:
  df=pd.DataFrame(st.session_state.history); st.dataframe(df,use_container_width=True,hide_index=True)
  st.download_button("Export CSV",df.to_csv(index=False).encode(),"gtr-history.csv","text/csv")
 else: st.info("No investigations in this session.")
elif page=="Intelligence sources":
 st.markdown('<div class="hero">Intelligence Sources</div>',unsafe_allow_html=True)
 for n,d,u in [("URLhaus","Malicious URL intelligence","https://urlhaus.abuse.ch/"),("ThreatFox","Malware-related IOCs","https://threatfox.abuse.ch/"),("AbuseIPDB","IP abuse reports; API key required","https://www.abuseipdb.com/"),("VirusTotal","Multi-engine reputation; API key required","https://www.virustotal.com/")]:
  with st.container(border=True): st.subheader(n); st.write(d); st.link_button("Open provider",u)
else:
 st.markdown('<div class="hero">See the Threat. Protect the Future.</div>',unsafe_allow_html=True)
 st.write("GTR is a defensive threat-intelligence aggregation prototype designed to make cyber safety information more accessible.")
 st.subheader("Public-benefit mission")
 st.write("Free basic checks, phishing awareness, support for small organisations and responsible reporting.")
 st.warning("GTR is not antivirus software or a law-enforcement tool. A missing feed match does not prove an indicator is benign. Do not submit confidential information.")
