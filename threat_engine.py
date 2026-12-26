import os,re,ipaddress,requests,base64
TIMEOUT=15
HEAD={"User-Agent":"GlobalThreatRadar/1.0 defensive-threat-intelligence"}
def classify(v):
 v=v.strip()
 try: ipaddress.ip_address(v); return "ip"
 except ValueError: pass
 if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}",v): return "hash"
 if v.lower().startswith(("http://","https://")): return "url"
 if "." in v and " " not in v: return "domain"
 return "unknown"
def err(e): return str(e).replace("\\n"," ")[:140]
def threatfox(v):
 try:
  r=requests.post("https://threatfox-api.abuse.ch/api/v1/",json={"query":"search_ioc","search_term":v},headers=HEAD,timeout=TIMEOUT); r.raise_for_status(); rows=r.json().get("data") or []
  if rows:
   x=rows[0]; return {"Source":"ThreatFox","Result":"Match","Details":f'{x.get("threat_type","IOC")} · {x.get("malware","unspecified")} · confidence {x.get("confidence_level","n/a")}'}
  return {"Source":"ThreatFox","Result":"No match","Details":"No matching IOC returned"}
 except Exception as e: return {"Source":"ThreatFox","Result":"Unavailable","Details":err(e)}
def urlhaus(v,kind):
 url=v if kind=="url" else "https://"+v
 try:
  r=requests.post("https://urlhaus-api.abuse.ch/v1/url/",data={"url":url},headers=HEAD,timeout=TIMEOUT); r.raise_for_status(); d=r.json()
  if d.get("query_status")=="ok": return {"Source":"URLhaus","Result":"Match","Details":f'{d.get("threat","Threat listing")} · {d.get("url_status","unknown")}'}
  return {"Source":"URLhaus","Result":"No match","Details":"No exact URL record returned"}
 except Exception as e: return {"Source":"URLhaus","Result":"Unavailable","Details":err(e)}
def abuseipdb(v):
 key=os.getenv("ABUSEIPDB_API_KEY")
 if not key: return {"Source":"AbuseIPDB","Result":"Not configured","Details":"Add ABUSEIPDB_API_KEY to hosting secrets"}
 try:
  r=requests.get("https://api.abuseipdb.com/api/v2/check",params={"ipAddress":v,"maxAgeInDays":90},headers={"Key":key,"Accept":"application/json"},timeout=TIMEOUT); r.raise_for_status(); d=r.json()["data"]
  n=d.get("totalReports",0); return {"Source":"AbuseIPDB","Result":"Report found" if n else "No reports","Details":f'{n} reports · abuse confidence {d.get("abuseConfidenceScore",0)}%'}
 except Exception as e: return {"Source":"AbuseIPDB","Result":"Unavailable","Details":err(e)}
def virustotal(v,kind):
 key=os.getenv("VIRUSTOTAL_API_KEY")
 if not key: return {"Source":"VirusTotal","Result":"Not configured","Details":"Optional API key not configured"}
 try:
  if kind=="hash": endpoint=f"https://www.virustotal.com/api/v3/files/{v}"
  elif kind=="domain": endpoint=f"https://www.virustotal.com/api/v3/domains/{v}"
  elif kind=="url": endpoint="https://www.virustotal.com/api/v3/urls/"+base64.urlsafe_b64encode(v.encode()).decode().strip("=")
  else: return {"Source":"VirusTotal","Result":"Not applicable","Details":"Not enabled for IP in this MVP"}
  r=requests.get(endpoint,headers={"x-apikey":key},timeout=TIMEOUT)
  if r.status_code==404: return {"Source":"VirusTotal","Result":"No match","Details":"No record returned"}
  r.raise_for_status(); stats=r.json().get("data",{}).get("attributes",{}).get("last_analysis_stats",{})
  m=stats.get("malicious",0); s=stats.get("suspicious",0); return {"Source":"VirusTotal","Result":"Match" if m or s else "No match","Details":f"{m} malicious · {s} suspicious · {sum(stats.values())} engines"}
 except Exception as e: return {"Source":"VirusTotal","Result":"Unavailable","Details":err(e)}
def investigate(v):
 k=classify(v); rows=[]; notes=[]
 if k=="ip":
  if not ipaddress.ip_address(v).is_global: notes.append("Non-public IP: public reputation sources may not provide meaningful results.")
  rows=[abuseipdb(v),threatfox(v),virustotal(v,k)]
 elif k in ("url","domain"):
  rows=[urlhaus(v,k),threatfox(v),virustotal(v,k)]
  if k=="domain": notes.append("URLhaus is primarily a URL feed; a domain lookup may not find every malicious URL on that domain.")
 elif k=="hash":
  rows=[threatfox(v),virustotal(v,k)]; notes.append("Hash reputation only. GTR does not download or execute files.")
 else: notes.append("Input format could not be classified.")
 return {"indicator":v,"type":k,"findings":rows,"notes":notes}
