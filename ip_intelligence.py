import ipaddress
import requests
import streamlit as st
from urllib.parse import quote

TIMEOUT = 12
HEADERS = {"User-Agent": "GlobalThreatRadar/1.3 (defensive IP intelligence)"}

def country_name(country_code: str) -> str:
    """Return the full country name from an RDAP ISO alpha-2 code."""
    code = (country_code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return country_code or "Not supplied"
    try:
        import pycountry
        country = pycountry.countries.get(alpha_2=code)
        if country:
            return getattr(country, "common_name", None) or country.name
    except Exception:
        pass
    return code





@st.cache_data(ttl=3600, show_spinner=False)
def fetch_ip_registration_country(ip_text: str) -> dict:
    """Look up the RDAP registration/allocation country for one public IP.

    The country is registry metadata, not proof of the server's physical location,
    the sender's country, or where a URL was created.
    """
    raw_ip = str(ip_text or "").strip()
    result = {
        "ip": raw_ip,
        "is_public": False,
        "country": None,
        "country_code": None,
        "network_name": None,
        "rdap_url": None,
        "ipinfo_url": None,
        "status": "unavailable",
        "note": "Country information was not available for this IP address.",
    }
    try:
        address = ipaddress.ip_address(raw_ip)
    except ValueError:
        result["status"] = "invalid_ip"
        result["note"] = "The extracted host is not a valid IP address."
        return result

    if not address.is_global:
        result["status"] = "not_public"
        result["note"] = "This is not a globally routable public IP address."
        return result

    normalised_ip = address.compressed
    result.update({
        "ip": normalised_ip,
        "is_public": True,
        "rdap_url": f"https://rdap.org/ip/{normalised_ip}",
        "ipinfo_url": f"https://ipinfo.io/{normalised_ip}",
    })
    try:
        response = requests.get(
            result["rdap_url"],
            headers=HEADERS,
            timeout=TIMEOUT,
        )
        if response.status_code == 404:
            result["status"] = "not_found"
            result["note"] = "No public RDAP registration record was returned for this IP."
            return result
        response.raise_for_status()
        data = response.json()
        code = str(data.get("country") or "").strip().upper()
        result.update({
            "country": country_name(code) if code else None,
            "country_code": code or None,
            "network_name": str(data.get("name") or "Not supplied")[:200],
            "status": "found",
            "note": (
                "Country is taken from the IP registration/allocation record. It is not a precise "
                "server location or the country of the person who sent the message."
            ),
        })
        if code and result.get("country"):
            result["country_map_url"] = (
                "https://www.google.com/maps/search/?api=1&query="
                + quote(result["country"])
            )
        if not code:
            result["status"] = "country_not_supplied"
            result["note"] = "The IP registry returned a network record but did not supply a country code."
    except requests.RequestException as exc:
        result["status"] = "lookup_error"
        result["note"] = f"RDAP country lookup unavailable ({type(exc).__name__})."
    except (ValueError, TypeError, KeyError) as exc:
        result["status"] = "lookup_error"
        result["note"] = f"RDAP country response could not be interpreted ({type(exc).__name__})."
    return result


@st.cache_data(ttl=3600, show_spinner=False)
def fetch_ip_profile(ip_text: str) -> dict:
    """
    Fetch registration metadata from RDAP and routing metadata from RIPEstat.
    Country in RDAP is registration/allocation metadata, not precise geolocation.
    RIPEstat commercial use requires prior contact with RIPE NCC.
    """
    result = {
        "ip": ip_text,
        "rdap": {},
        "routing": {},
        "sources": [],
        "notes": [],
    }

    try:
        address = ipaddress.ip_address(ip_text)
    except ValueError:
        result["notes"].append("The supplied value is not a valid IP address.")
        return result

    if not address.is_global:
        result["notes"].append(
            "This is not a globally routable public IP address. Public RDAP and routing records may be unavailable."
        )
        return result

    # RDAP bootstrap endpoint redirects to the responsible Regional Internet Registry.
    try:
        response = requests.get(
            f"https://rdap.org/ip/{ip_text}",
            headers=HEADERS,
            timeout=TIMEOUT,
        )
        if response.status_code == 404:
            result["notes"].append("RDAP returned no registration record for this address.")
        else:
            response.raise_for_status()
            data = response.json()
            result["rdap"] = {
                "Network name": data.get("name") or "Not supplied",
                "Handle": data.get("handle") or "Not supplied",
                "Country (registry record)": country_name(data.get("country") or ""),
                "Registry country code": (data.get("country") or "Not supplied").upper(),
                "IP version": data.get("ipVersion") or address.version,
                "Start address": data.get("startAddress") or "Not supplied",
                "End address": data.get("endAddress") or "Not supplied",
                "Network type": data.get("type") or "Not supplied",
                "Parent handle": data.get("parentHandle") or "Not supplied",
            }

            # Privacy minimisation: retain organisation-only vCard fields.
            # Do not display individual names, contact handles, emails,
            # postal addresses or phone numbers from registry contacts.
            org_names = []
            for entity in data.get("entities") or []:
                if not isinstance(entity, dict):
                    continue
                vcard = entity.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "org":
                            value = item[3]
                            if isinstance(value, list):
                                value = " ".join(str(part) for part in value if part)
                            if isinstance(value, str) and value.strip():
                                org_names.append(value.strip())
            if org_names:
                result["rdap"]["Registered organisation (if supplied)"] = ", ".join(dict.fromkeys(org_names))[:300]

            result["sources"].append({
                "name": "RDAP",
                "url": "https://rdap.org/",
                "description": "IP registration and allocation record",
            })
    except requests.RequestException as exc:
        result["notes"].append(f"RDAP lookup unavailable: {str(exc)[:160]}")
    except (ValueError, TypeError, KeyError) as exc:
        result["notes"].append(f"RDAP response could not be interpreted: {str(exc)[:160]}")

    # RIPEstat provides the containing prefix and announcing ASN using RIPE RIS.
    try:
        response = requests.get(
            "https://stat.ripe.net/data/network-info/data.json",
            params={"resource": ip_text, "sourceapp": "global-threat-radar"},
            headers=HEADERS,
            timeout=TIMEOUT,
        )
        response.raise_for_status()
        payload = response.json()
        data = payload.get("data") or {}
        asns = data.get("asns") or []
        prefix = data.get("prefix") or "Not announced / not returned"

        asn_values = []
        for item in asns:
            if isinstance(item, dict):
                value = item.get("asn") or item.get("resource")
            else:
                value = item
            if value is not None:
                try:
                    asn_values.append(int(str(value).replace("AS", "")))
                except (TypeError, ValueError):
                    continue

        result["routing"] = {
            "Announced prefix": prefix,
            "Origin ASN(s)": ", ".join(f"AS{x}" for x in asn_values) if asn_values else "Not returned",
        }

        holders = []
        for asn in asn_values[:3]:
            try:
                holder_response = requests.get(
                    "https://stat.ripe.net/data/as-overview/data.json",
                    params={"resource": f"AS{asn}", "sourceapp": "global-threat-radar"},
                    headers=HEADERS,
                    timeout=TIMEOUT,
                )
                holder_response.raise_for_status()
                holder_data = (holder_response.json().get("data") or {})
                holder = holder_data.get("holder")
                if holder:
                    holders.append(f"AS{asn}: {holder}")
            except (requests.RequestException, ValueError, TypeError):
                continue

        if holders:
            result["routing"]["ASN holder"] = " | ".join(holders)[:500]

        result["sources"].append({
            "name": "RIPEstat",
            "url": "https://stat.ripe.net/",
            "description": "Observed routing prefix and origin ASN",
        })
        # External ASN-level views are linked separately from exact-IP reputation.
        result["asn_links"] = [
            {"name": "AbuseIPDB ASN reputation (network-level)", "url": f"https://www.abuseipdb.com/check/AS{asn_values[0]}"},
            {"name": "BGP routing details", "url": f"https://bgp.he.net/AS{asn_values[0]}"},
        ] if asn_values else []
        result["notes"].append(
            "ASN-level reputation aggregates reports across addresses in the network; it is not evidence that this exact IP was involved."
        )
        result["notes"].append(
            "RIPEstat data is subject to RIPE NCC service terms. Contact RIPE NCC before using this data commercially."
        )
    except requests.RequestException as exc:
        result["notes"].append(f"RIPEstat routing lookup unavailable: {str(exc)[:160]}")
    except (ValueError, TypeError, KeyError) as exc:
        result["notes"].append(f"RIPEstat response could not be interpreted: {str(exc)[:160]}")

    result["notes"].append(
        "RDAP country describes the registration record, not the precise physical location of a server, operator or attacker."
    )
    result["notes"].append(
        "ASN and prefix identify network routing information; they do not establish malicious activity or ownership of an individual server."
    )
    return result
