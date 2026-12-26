import json

RANSOM_ISAC_URL = "https://ransom-isac.org/blog/emperador-ransomware/"

def _dot_label(value):
    """Safely quote text for Graphviz labels."""
    return json.dumps(str(value))

def build_ip_relationship_graph(ip_address: str, profile: dict | None = None) -> str:
    """
    Build a passive evidence graph from RDAP/RIPEstat fields and curated
    historical reporting. It does not infer an operator identity, physical
    location, current activity, or maliciousness from network ownership.
    """
    profile = profile or {}
    rdap = profile.get("rdap") or {}
    routing = profile.get("routing") or {}

    lines = [
        "digraph G {",
        'graph [bgcolor="#0e1929", rankdir=LR, pad="0.28", nodesep="0.45", ranksep="0.75", splines=true];',
        'node [shape=box, style="rounded,filled", fontname="Arial", fontsize=10, color="#3a5876", fillcolor="#142b43", fontcolor="#f0f6ff", margin="0.16,0.10"];',
        'edge [fontname="Arial", fontsize=9, color="#82a2c4", fontcolor="#c5d3e3", arrowsize=0.7];',
    ]

    ip_label = "Investigated IP\n" + ip_address
    lines.append("ip_target [label=" + _dot_label(ip_label) + ', fillcolor="#124b4a", color="#45c9b0", penwidth=2];')

    prefix = routing.get("Announced prefix")
    asn = routing.get("Origin ASN(s)")
    holder = routing.get("ASN holder")

    if prefix and prefix != "Not announced / not returned":
        prefix_label = "Routed prefix\n" + str(prefix)
        lines.append("prefix [label=" + _dot_label(prefix_label) + ', fillcolor="#172c45"];')
        lines.append('ip_target -> prefix [label="RIPEstat routing record", style=solid];')

    if asn and asn != "Not returned":
        asn_label = "Origin ASN\n" + str(asn)
        if holder:
            asn_label += "\n" + str(holder)
        lines.append("asn [label=" + _dot_label(asn_label) + ', fillcolor="#172c45"];')
        parent = "prefix" if prefix and prefix != "Not announced / not returned" else "ip_target"
        lines.append(parent + ' -> asn [label="observed origin ASN", style=solid];')

    network_name = rdap.get("Network name")
    registry_country = rdap.get("Country (registry record)")
    if network_name or registry_country:
        registration_label = "RDAP allocation record"
        if network_name:
            registration_label += "\n" + str(network_name)
        if registry_country:
            registration_label += "\nRegistry country: " + str(registry_country)
        lines.append("rdap [label=" + _dot_label(registration_label) + ', fillcolor="#172c45"];')
        lines.append('ip_target -> rdap [label="registration metadata", style=solid];')

    if ip_address == "89.19.223.126":
        lines.extend([
            'report [label="Ransom-ISAC report\nPublished 15 Dec 2026", fillcolor="#3b2c19", color="#c99a50"];',
            'host_evidence [label="Historical host observations\nCobalt Strike teamserver + open directory", fillcolor="#173b39", color="#45c9b0"];',
            'campaign [label="Emperador ransomware\nhistorical campaign", fillcolor="#3b2028", color="#c56c7d"];',
            'earlier_ip [label="89.19.223.121\nearlier address", fillcolor="#1d2940"];',
            'fingerprints [label="Shared SSH host keys\nand two TLS certificates", fillcolor="#243149"];',
            'report -> ip_target [label="Direct observations\n1–29 Oct 2026", style=solid, color="#58c8ad"];',
            'ip_target -> host_evidence [label="Reported host evidence\nConfirmed in report", style=solid, color="#58c8ad"];',
            'host_evidence -> campaign [label="Linux kit staging\nProbable assessment", style=dashed, color="#d3a45e"];',
            'earlier_ip -> fingerprints [label="matching fingerprints", style=solid];',
            'fingerprints -> ip_target [label="matching fingerprints", style=solid];',
            'earlier_ip -> ip_target [label="operator move\nProbable assessment", style=dashed, color="#d3a45e"];'
        ])
    elif ip_address == "89.19.223.121":
        lines.extend([
            'report [label="Ransom-ISAC report\nPublished 15 Dec 2026", fillcolor="#3b2c19", color="#c99a50"];',
            'later_ip [label="89.19.223.126\nlater reported host", fillcolor="#173b39"];',
            'fingerprints [label="Shared SSH host keys\nand two TLS certificates", fillcolor="#243149"];',
            'campaign [label="Emperador ransomware\nhistorical campaign", fillcolor="#3b2028", color="#c56c7d"];',
            'report -> ip_target [label="Earlier address seen\n30 Aug–16 Sep 2026", style=solid];',
            'ip_target -> fingerprints [label="matching fingerprints", style=solid];',
            'fingerprints -> later_ip [label="matching fingerprints", style=solid];',
            'ip_target -> later_ip [label="operator move\nProbable assessment", style=dashed, color="#d3a45e"];',
            'later_ip -> campaign [label="indirect campaign context\nvia 89.19.223.126 only", style=dashed, color="#d3a45e"];'
        ])

    lines.extend([
        'note [shape=note, label="Solid = registry/routing records or report-confirmed observations\\nDashed = probable interpretation in source report", fillcolor="#19263a", color="#526882", fontsize=8];',
        'ip_target -> note [style=dotted, arrowhead=none, color="#7f91a8"];',
        "}"
    ])
    return "\n".join(lines)
