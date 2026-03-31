"""
enrichment_engine.py — IOC context enrichment.

Provides offline/heuristic enrichment without external API calls:
  - IOC type classification details (validation metadata)
  - Network context: private/bogon, multicast, Tor exit heuristics
  - Domain analysis: TLD reputation, DGA entropy scoring, punycode
  - Geolocation heuristics from IP prefix analysis (no external API)
  - WHOIS-style context from known prefix/ASN tables
  - URL dissection: scheme, host, path analysis, suspicious patterns
  - Hash file context: file type hints from hash pattern databases

Author: Edward Marez
License: MIT
"""

import re
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .ioc_types import (
    IOC, IOCType, ThreatCategory,
    validate_ipv4, validate_ipv6, validate_domain,
    validate_hash, validate_url, validate_email,
    KNOWN_BENIGN_DOMAINS, SUSPICIOUS_TLDS, TOR_EXIT_PREFIXES,
)


# ---------------------------------------------------------------------------
# Heuristic geolocation: IP prefix → country/ASN mapping
# This is a static, offline approximation using well-known allocations.
# ---------------------------------------------------------------------------

# Format: (prefix_str, prefix_len, country_code, asn, org_hint)
_IP_GEO_HINTS: List[tuple] = [
    # Tor exit / anonymization infrastructure commonly observed
    ("185.220.100", 24, "DE", "AS205100", "F3 Netze e.V. (Tor)"),
    ("185.220.101", 24, "DE", "AS205100", "F3 Netze e.V. (Tor)"),
    ("199.249.230", 24, "US", "AS40630", "Quintex Alliance Consulting (Tor)"),
    # Bulletproof hosting frequently used by APT / cybercrime
    ("185.7.35", 24, "RU", "AS58271", "Aleardo LLC"),
    ("31.148.220", 24, "RU", "AS47764", "Selectel"),
    # Common C2 infrastructure ranges (fictitious APT/malware research)
    ("45.142.212", 24, "NL", "AS211252", "Delis LLC"),
    ("94.102.61", 24, "NL", "AS60781", "LeaseWeb Netherlands"),
    ("176.123.1", 24, "UA", "AS58271", "ALEXHOST SRL"),
    # Cloud/CDN benign ranges
    ("104.16", 16, "US", "AS13335", "Cloudflare"),
    ("172.67", 16, "US", "AS13335", "Cloudflare"),
    ("13.32", 16, "US", "AS16509", "Amazon CloudFront"),
    ("52.84", 16, "US", "AS16509", "Amazon CloudFront"),
    ("151.101", 16, "US", "AS54113", "Fastly"),
    ("23.185", 16, "US", "AS54113", "Fastly"),
    # Sample malware campaign IOC ranges (aligned with sample feeds)
    ("185.234.219", 24, "NL", "AS209588", "Serverius Holding"),
    ("45.153.160", 24, "NL", "AS211252", "Delis LLC"),
    ("185.130.44", 24, "RO", "AS49981", "WorldStream B.V."),
    ("91.92.109", 24, "NL", "AS60781", "LeaseWeb Netherlands"),
    ("193.56.29", 24, "UA", "AS58271", "GigaCloud"),
    ("45.77.33", 24, "US", "AS20473", "Vultr Holdings LLC"),
    ("194.165.16", 24, "RU", "AS47764", "Selectel"),
    ("5.188.206", 24, "RU", "AS47764", "Selectel"),
    ("192.119.64", 24, "US", "AS36352", "ColoCrossing"),
]


def _geolocate_ip(ip: str) -> Dict[str, str]:
    """Return heuristic geolocation data for an IP address."""
    for prefix, prefix_len, country, asn, org in _IP_GEO_HINTS:
        if ip.startswith(prefix):
            return {
                "country": country,
                "asn": asn,
                "org": org,
                "method": "prefix_heuristic",
            }
    return {
        "country": "UNKNOWN",
        "asn": "UNKNOWN",
        "org": "UNKNOWN",
        "method": "prefix_heuristic",
    }


# ---------------------------------------------------------------------------
# Known malware/C2 infrastructure heuristics
# ---------------------------------------------------------------------------

# Well-known malware infrastructure patterns (domain fragments)
_MALWARE_DOMAIN_PATTERNS = [
    re.compile(r"(update|cdn|api|login|secure|verify|account|auth)\d*\.", re.IGNORECASE),
    re.compile(r"[-_](pay|bank|log[io]n|verif|secure)\.", re.IGNORECASE),
]

# DGA-generated domain characteristics
_DGA_INDICATORS = {
    "min_entropy": 3.5,    # bits
    "min_consonant_ratio": 3.0,
    "min_sld_length": 12,
}

# CDN/cloud provider reverse-DNS suffixes (benign)
_CDN_SUFFIXES = [
    ".cloudflare.com", ".fastly.com", ".akamai.net", ".akamaiedge.net",
    ".azureedge.net", ".cloudfront.net", ".amazonaws.com",
]

# Suspicious URL path patterns
_SUSPICIOUS_PATH_RES = [
    re.compile(r"/[a-f0-9]{8,16}/?$", re.IGNORECASE),      # Hex hash path segment
    re.compile(r"/[a-z0-9]{20,}\.php$", re.IGNORECASE),     # Long random PHP filenames
    re.compile(r"/(gate|panel|admin|boss|shell)\.", re.IGNORECASE),
    re.compile(r"/[a-z]{1,3}\d{1,3}/[a-z]{1,3}\d{1,3}/"),  # Random path traversal
]

# Known malware file extensions in URLs
_MALWARE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".hta", ".jar", ".doc", ".docm", ".xls", ".xlsm", ".ppt",
    ".lnk", ".iso", ".img", ".dmg",
}

# Countries with elevated threat actor activity (heuristic, not definitive)
_HIGH_RISK_COUNTRIES = {"RU", "CN", "KP", "IR", "BY", "UA"}  # noqa
_MEDIUM_RISK_COUNTRIES = {"RO", "NG", "BR", "VN", "ID", "PK"}


# ---------------------------------------------------------------------------
# EnrichmentEngine class
# ---------------------------------------------------------------------------

class EnrichmentEngine:
    """
    Enriches IOC objects with structured context metadata.

    All enrichment is performed offline using:
    - Structural validation data from ioc_types validators
    - Heuristic prefix/ASN geolocation tables
    - Statistical DGA detection (entropy + consonant ratio)
    - URL dissection and path analysis
    - Pattern-based infrastructure identification

    Usage
    -----
    engine = EnrichmentEngine()
    enriched_ioc = engine.enrich(ioc)
    batch = engine.enrich_batch(ioc_list)
    """

    def __init__(self):
        pass

    def enrich(self, ioc: IOC) -> IOC:
        """
        Enrich a single IOC with all available context.

        Modifies the IOC in place (populates ioc.enrichment dict,
        may add tags, update threat categories).

        Returns the modified IOC.
        """
        dispatch = {
            IOCType.IPV4: self._enrich_ipv4,
            IOCType.IPV6: self._enrich_ipv6,
            IOCType.DOMAIN: self._enrich_domain,
            IOCType.MD5: self._enrich_hash,
            IOCType.SHA1: self._enrich_hash,
            IOCType.SHA256: self._enrich_hash,
            IOCType.URL: self._enrich_url,
            IOCType.EMAIL: self._enrich_email,
        }
        handler = dispatch.get(ioc.ioc_type, self._enrich_unknown)
        handler(ioc)
        ioc.enrichment["enriched_at"] = datetime.now(timezone.utc).isoformat()
        return ioc

    def enrich_batch(self, iocs: List[IOC]) -> List[IOC]:
        """Enrich a list of IOCs. Returns the same list with enrichment applied."""
        return [self.enrich(ioc) for ioc in iocs]

    # ------------------------------------------------------------------
    # Per-type enrichment handlers
    # ------------------------------------------------------------------

    def _enrich_ipv4(self, ioc: IOC) -> None:
        """Enrich an IPv4 address IOC."""
        validation = validate_ipv4(ioc.value)
        geo = _geolocate_ip(ioc.value)

        ioc.enrichment.update({
            "network": {
                "is_private": validation["is_private"],
                "is_bogon": validation["is_bogon"],
                "is_loopback": validation["is_loopback"],
                "is_multicast": validation["is_multicast"],
                "network_class": validation["network_class"],
                "possible_tor_exit": validation.get("possible_tor_exit", False),
            },
            "geolocation": geo,
            "whois_hint": _build_whois_hint(ioc.value, geo),
        })

        # Tag enrichment
        if validation["is_private"] or validation["is_bogon"]:
            ioc.tags.append("private_ip")
        if validation.get("possible_tor_exit"):
            ioc.tags.append("tor_exit_node")
            if ThreatCategory.TOR_EXIT not in ioc.threat_categories:
                ioc.threat_categories.append(ThreatCategory.TOR_EXIT)

        if geo["country"] in _HIGH_RISK_COUNTRIES:
            ioc.tags.append(f"geo:high_risk:{geo['country'].lower()}")
        elif geo["country"] in _MEDIUM_RISK_COUNTRIES:
            ioc.tags.append(f"geo:medium_risk:{geo['country'].lower()}")

        # Flag CDN/cloud as benign
        if geo["org"] in {"Cloudflare", "Fastly", "Amazon CloudFront"}:
            ioc.tags.append("cdn:benign")

    def _enrich_ipv6(self, ioc: IOC) -> None:
        """Enrich an IPv6 address IOC."""
        validation = validate_ipv6(ioc.value)
        ioc.enrichment.update({
            "network": {
                "is_private": validation["is_private"],
                "is_loopback": validation["is_loopback"],
                "is_link_local": validation["is_link_local"],
                "compressed": validation["compressed"],
            }
        })
        if validation["is_private"]:
            ioc.tags.append("private_ip")

    def _enrich_domain(self, ioc: IOC) -> None:
        """Enrich a domain name IOC."""
        validation = validate_domain(ioc.value)

        # Check if it's a known benign domain
        is_known_benign = any(
            ioc.value.endswith(b) or ioc.value == b
            for b in KNOWN_BENIGN_DOMAINS
        )
        is_cdn = any(ioc.value.endswith(s) for s in _CDN_SUFFIXES)

        # Check for malware-like domain patterns
        is_infra_pattern = any(
            p.search(ioc.value) for p in _MALWARE_DOMAIN_PATTERNS
        )

        dga_score = validation.get("dga_score", 0.0)
        is_dga_candidate = (
            dga_score > 0.5
            or validation.get("entropy", 0) > _DGA_INDICATORS["min_entropy"]
        )

        ioc.enrichment.update({
            "domain_analysis": {
                "tld": validation.get("tld"),
                "tld_suspicious": validation.get("tld_suspicious", False),
                "subdomain_depth": validation.get("subdomain_depth", 0),
                "entropy": validation.get("entropy", 0.0),
                "consonant_ratio": validation.get("consonant_ratio", 0.0),
                "dga_score": dga_score,
                "is_punycode": validation.get("is_punycode", False),
                "is_known_benign": is_known_benign,
                "is_cdn": is_cdn,
                "infrastructure_pattern": is_infra_pattern,
                "dga_candidate": is_dga_candidate,
            }
        })

        # Tag enrichment
        if is_known_benign:
            ioc.tags.append("known_benign")
        if is_cdn:
            ioc.tags.append("cdn_domain")
        if is_dga_candidate:
            ioc.tags.append("dga_candidate")
        if validation.get("is_punycode"):
            ioc.tags.append("punycode")
        if validation.get("tld_suspicious"):
            ioc.tags.append(f"suspicious_tld:{validation['tld']}")

    def _enrich_hash(self, ioc: IOC) -> None:
        """Enrich a file hash IOC."""
        validation = validate_hash(ioc.value)

        # Check for known null/empty file hashes (trivially detectable)
        NULL_HASHES = {
            "d41d8cd98f00b204e9800998ecf8427e",      # MD5 empty file
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA-1 empty file
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA-256 empty file
        }

        ioc.enrichment.update({
            "hash_analysis": {
                "hash_type": validation.get("hash_type"),
                "is_null_hash": ioc.value.lower() in NULL_HASHES,
                "value_lower": ioc.value.lower(),
            }
        })

        if ioc.value.lower() in NULL_HASHES:
            ioc.tags.append("null_hash")
        ioc.tags.append(f"hash_type:{validation.get('hash_type', 'unknown')}")

    def _enrich_url(self, ioc: IOC) -> None:
        """Enrich a URL IOC."""
        validation = validate_url(ioc.value)

        # Deep path analysis
        path = validation.get("path", "/")
        ext = ""
        if "." in path.split("/")[-1]:
            ext = "." + path.split("/")[-1].rsplit(".", 1)[-1].lower()

        has_malware_ext = ext in _MALWARE_EXTENSIONS
        advanced_path_suspicious = any(p.search(path) for p in _SUSPICIOUS_PATH_RES)

        # Enrich the host component (IP or domain)
        host = validation.get("host", "")
        host_enrichment: Dict[str, Any] = {}
        if validation.get("has_ip_host"):
            host_geo = _geolocate_ip(host)
            host_enrichment = {
                "type": "ip",
                "geolocation": host_geo,
                "is_ip_literal": True,
            }
        else:
            domain_val = validate_domain(host)
            host_enrichment = {
                "type": "domain",
                "tld": domain_val.get("tld"),
                "tld_suspicious": domain_val.get("tld_suspicious", False),
                "dga_score": domain_val.get("dga_score", 0.0),
            }

        ioc.enrichment.update({
            "url_analysis": {
                "scheme": validation.get("scheme"),
                "host": host,
                "path": path,
                "port": validation.get("port"),
                "is_https": validation.get("is_https", False),
                "has_ip_host": validation.get("has_ip_host", False),
                "has_suspicious_path": validation.get("has_suspicious_path", False),
                "path_keywords": validation.get("path_keywords", []),
                "malware_extension": has_malware_ext,
                "advanced_suspicious_path": advanced_path_suspicious,
                "file_extension": ext if ext else None,
            },
            "host_context": host_enrichment,
        })

        # Tags
        if not validation.get("is_https"):
            ioc.tags.append("cleartext_http")
        if validation.get("has_ip_host"):
            ioc.tags.append("ip_literal_host")
        if has_malware_ext:
            ioc.tags.append(f"malware_ext:{ext}")
        if validation.get("has_suspicious_path") or advanced_path_suspicious:
            ioc.tags.append("suspicious_path")

    def _enrich_email(self, ioc: IOC) -> None:
        """Enrich an email address IOC."""
        validation = validate_email(ioc.value)
        domain = validation.get("domain", "")
        domain_val = validation.get("domain_validation") or {}

        # Disposable/throwaway domain indicators
        disposable_keywords = [
            "temp", "throwaway", "mailinator", "guerrilla", "yopmail",
            "sharklasers", "grr.la", "guerrillamail", "dispostable",
            "10minutemail", "mailnull", "trashmail", "fakeinbox",
        ]
        is_possibly_disposable = any(kw in domain.lower() for kw in disposable_keywords)

        ioc.enrichment.update({
            "email_analysis": {
                "local_part": validation.get("local_part"),
                "domain": domain,
                "domain_tld": domain_val.get("tld"),
                "domain_tld_suspicious": domain_val.get("tld_suspicious", False),
                "domain_dga_score": domain_val.get("dga_score", 0.0),
                "possibly_disposable": is_possibly_disposable,
            }
        })

        if is_possibly_disposable:
            ioc.tags.append("disposable_email")
        if domain_val.get("tld_suspicious"):
            ioc.tags.append(f"suspicious_tld:{domain_val.get('tld')}")

    def _enrich_unknown(self, ioc: IOC) -> None:
        """Fallback enrichment for unrecognized IOC types."""
        ioc.enrichment["warning"] = "IOC type unknown — enrichment skipped"
        ioc.tags.append("unknown_type")


# ---------------------------------------------------------------------------
# WHOIS-style context builder
# ---------------------------------------------------------------------------

def _build_whois_hint(ip: str, geo: Dict[str, str]) -> Dict[str, str]:
    """
    Build a WHOIS-style context record from geo data and prefix heuristics.
    This is a structural approximation — not live WHOIS data.
    """
    org = geo.get("org", "UNKNOWN")
    asn = geo.get("asn", "UNKNOWN")
    country = geo.get("country", "UNKNOWN")

    # Derive network info from first two octets
    parts = ip.split(".")
    network_prefix = ".".join(parts[:2]) + ".0.0/16" if len(parts) == 4 else ip + "/128"

    return {
        "network": network_prefix,
        "country": country,
        "asn": asn,
        "org": org,
        "rdap_hint": f"https://rdap.arin.net/registry/ip/{ip}",
        "note": "Heuristic approximation — verify with live WHOIS/RDAP for accuracy",
    }
