def assess_risk(result):
 rows=result.get("findings",[])
 matches=[x for x in rows if x.get("Result") in ("Match","Report found")]
 usable=[x for x in rows if x.get("Result") not in ("Unavailable","Not configured","Not applicable")]
 if result.get("type")=="unknown": return {"score":"—","label":"Unclassified","confidence":"Low"}
 if not usable: return {"score":"—","label":"Insufficient data","confidence":"Low"}
 if matches: return {"score":min(90,55+15*(len(matches)-1)),"label":"Reported / suspicious","confidence":"Medium" if len(matches)==1 else "Higher"}
 return {"score":5,"label":"No match found","confidence":"Low"}
