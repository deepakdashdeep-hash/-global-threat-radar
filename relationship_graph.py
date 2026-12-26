import json

RANSOM_ISAC_URL = "https://ransom-isac.org/blog/emperador-ransomware/"

def _dot(value):
    """Quote untrusted or provider-supplied text safely for a DOT label."""
    return json.dumps(str(value))

def build_ip_relationship_graph(ip_address: str, profile: dict | None = None) -> str:
    """
    Build a passive-evidence relationship graph.

    Solid edges represent registry/routing metadata or observations classified
    as confirmed by the cited report. Dashed edges represent the report's
    probable assessment. This graph does not infer physical location, actor
    identity, or current malicious activity.
    """
    profile = profile or {}
    rdap = profile.get("rdap") or {}
    routing = profile.get("routing") or {}

    lines = [
        "digraph G {",
        'graph [bgcolor="#0e1929", rankdir=LR, pad="0.28", nodesep="0.42", ranksep="0.72", splines=true];',
        'node [shape=box, style="rounded,filled", fontname="Arial", fontsize=10, color="#3a5876", fillcolor="#142b43", fontcolor="#f0f6ff", margin="0.16,0.10"];',
        'edge [fontname="Arial", fontsize=9, color="#82a2c4", fontcolor="#c5d3e3", arrowsize=0.7];',
    ]

    ip_label = f"Investigated IP\\n{ip_address}"
    lines.append(f"focus_ip [label={_dot(ip_label)}, fillcolor=\"#124b4a\", color=\"#45c9b0\", penwidth=2];")

    prefix = routing.get("Announced prefix")
    asn = routing.get("Origin ASN(s)")
    holder = routing.get("ASN holder")
    if prefix and prefix != "Not announced / not returned":
        lines.append(f"prefix [label={_dot('Routed prefix\\n' + str(prefix))}, fillcolor=\"#172c45\"];")
        lines.append('focus_ip -> prefix [label="RIPEstat route record", style=solid];')
    if asn and asn != "Not returned":
        asn_label = str(asn)
        if holder:
            asn_label += "\\n" + str(holder)
        lines.append(f"asn [label={_dot('Origin ASN\\n' + asn_label)}, fillcolor=\"#172c45\"];")
        lines.append(('prefix' if prefix and prefix != "Not announced / not returned" else 'focus_ip') +
                     ' -> asn [label="observed origin ASN", style=solid];')

    network_name = rdap.get("Network name")
    registry_country = rdap.get("Country (registry record)")
    if network_name or registry_country:
        reg_label = "RDAP allocation record"
        if network_name:
            reg_label += "\\n" + str(network_name)
        if registry_country:
            reg_label += "\\nRegistry country: " + str(registry_country)
        lines.append(f"rdap [label={_dot(reg_label)}, fillcolor=\"#172c45\"];")
        lines.append('focus_ip -> rdap [label="registration metadata", style=solid];')

    if ip_address in ("89.19.223.126", "89.19.223.121"):
        lines.extend([
            'report [label="Ransom-ISAC public report\\n15 Dec 2026", fillcolor="#3b2c19", color="#c99a50"];',
            'emperador [label="Emperador ransomware\\nhistorical campaign", fillcolor="#3b2028", color="#c56c7d"];',
            'ip126 [label="89.19.223.126\\nreported host", fillcolor="#173b39", color="#45c9b0"];',
            'ip121 [label="89.19.223.121\\nearlier address", fillcolor="#1d2940"];',
            'fingerprints [label="Shared SSH host keys\\nand two TLS certificates", fillcolor="#243149"];',
            'report -> ip126 [label="Confirmed in report:\\nteamserver + open directory", style=solid, color="#58c8ad"];',
            'ip126 -> emperador [label="Probable: Linux kit\\nstaging assessment", style=dashed, color="#d3a45e"];',
            'ip121 -> fingerprints [label="same fingerprints\\n(report classifies confirmed)", style=solid];',
            'fingerprints -> ip126 [label="same fingerprints\\n(report classifies confirmed)", style=solid];',
            'ip121 -> ip126 [label="Probable: operator\\nmoved teamserver", style=dashed, color="#d3a45e"];',
            f'report_note [shape=note, label={_dot("Source: Ransom-ISAC · " + RANSOM_ISAC_URL)}, fillcolor="#19263a", color="#526882", fontsize=8];',
            'report -> report_note [style=dotted, arrowhead=none, color="#7f91a8"];'
        ])
        if ip_address == "89.19.223.121":
            lines.append('ip121 [label="Investigated IP\\n89.19.223.121", fillcolor="#124b4a", color="#45c9b0", penwidth=2];')
            lines.append('ip126 [label="89.19.223.126\\nreported later host", fillcolor="#173b39"];')
        else:
            lines.append('ip126 [label="Investigated IP\\n89.19.223.126", fillcolor="#124b4a", color="#45c9b0", penwidth=2];')

    lines.append("}")
    return "\\n".join(lines)
