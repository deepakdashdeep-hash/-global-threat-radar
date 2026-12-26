HISTORICAL_IP_REFERENCES = {
    "89.19.223.126": [
        {
            "campaign": "Emperador ransomware",
            "claim": "Ransom-ISAC's public TLP:CLEAR report identifies this IP as hosting a cracked Cobalt Strike teamserver and an open directory containing Linux kit files.",
            "confidence": "Confirmed",
            "observed_period": "1–29 October 2026 (observations varied by service)",
            "published_date": "15 December 2026",
            "source_title": "From Cobalt Strike hunting for BeaconBeagle to Emperador ransomware",
            "source_name": "Ransom-ISAC",
            "source_url": "https://ransom-isac.org/blog/emperador-ransomware/",
            "scope_note": "The same report assesses the Linux ransomware-kit staging interpretation as Probable. This does not mean the IP is currently active."
        },
        {
            "campaign": "Emperador ransomware",
            "claim": "The report assesses that the open directory observed on this IP, alongside the Cobalt Strike teamserver, contained a Linux ransomware kit in staging.",
            "confidence": "Probable",
            "observed_period": "16–23 October 2026 (open-directory observations)",
            "published_date": "15 December 2026",
            "source_title": "From Cobalt Strike hunting for BeaconBeagle to Emperador ransomware",
            "source_name": "Ransom-ISAC",
            "source_url": "https://ransom-isac.org/blog/emperador-ransomware/",
            "scope_note": "This is the report author's assessment, not a live scan or proof of present-day control."
        },
    ],
    "89.19.223.121": [
        {
            "campaign": "Emperador infrastructure – related historical address",
            "claim": "Ransom-ISAC reports that this earlier address shared SSH host keys and TLS certificates with 89.19.223.126. The report assesses that the same operator probably moved the teamserver.",
            "confidence": "Probable",
            "observed_period": "30 August–16 September 2026",
            "published_date": "15 December 2026",
            "source_title": "From Cobalt Strike hunting for BeaconBeagle to Emperador ransomware",
            "source_name": "Ransom-ISAC",
            "source_url": "https://ransom-isac.org/blog/emperador-ransomware/",
            "scope_note": "The report explicitly says its data does not show whether 89.19.223.121 also served the ransomware kit."
        }
    ]
}

def get_historical_ip_references(ip_address: str) -> list:
    """Return curated, dated public research references for an exact IP."""
    return HISTORICAL_IP_REFERENCES.get(ip_address.strip(), [])
