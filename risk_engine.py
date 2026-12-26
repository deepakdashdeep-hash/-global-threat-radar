def assess_risk(result):
    """
    Conservative triage. Provider errors, missing credentials and unknown
    responses must never be counted as clean/no-match evidence.
    """
    rows = result.get("findings", [])
    if result.get("type") == "unknown":
        return {"score": "—", "label": "Unclassified", "confidence": "Low"}

    matches = [x for x in rows if x.get("Result") in ("Match", "Report found")]
    valid_no_matches = [x for x in rows if x.get("Result") in ("No match", "No reports")]
    failures = [x for x in rows if x.get("Result") in (
        "Unavailable", "Not configured", "Unexpected response",
        "No usable result", "Not applicable"
    )]

    if matches:
        score = min(95, 60 + 15 * (len(matches) - 1))
        return {"score": score, "label": "Reported / suspicious",
                "confidence": "Medium" if len(matches) == 1 else "Higher"}

    if valid_no_matches and not failures:
        return {"score": "—", "label": "No match in queried sources",
                "confidence": "Low"}

    if valid_no_matches and failures:
        return {"score": "—", "label": "Inconclusive — partial source coverage",
                "confidence": "Low"}

    return {"score": "—", "label": "Insufficient data",
            "confidence": "Low"}
