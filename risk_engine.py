def assess_risk(result):
    """
    Evidence triage only. A numeric score is intentionally not calculated:
    the current provider mix and weights have not been calibrated or validated.
    """
    rows = result.get("findings", [])
    if result.get("type") == "unknown":
        return {"score": "—", "label": "Unclassified", "confidence": "Input not recognised"}

    matches = [x for x in rows if x.get("Result") in ("Match", "Report found")]
    valid_no_matches = [x for x in rows if x.get("Result") in ("No match", "No reports")]
    failures = [x for x in rows if x.get("Result") in (
        "Unavailable", "Not configured", "Unexpected response",
        "No usable result", "Not applicable"
    )]

    if matches:
        return {
            "score": "—",
            "label": "Reported / suspicious",
            "confidence": f"{len(matches)} source match(es)"
        }

    if valid_no_matches and not failures:
        return {"score": "—", "label": "No match in queried sources",
                "confidence": f"{len(valid_no_matches)} source(s) checked"}

    if valid_no_matches and failures:
        return {"score": "—", "label": "Inconclusive — partial source coverage",
                "confidence": "Some sources unavailable"}

    return {"score": "—", "label": "Insufficient data",
            "confidence": "No usable source result"}
