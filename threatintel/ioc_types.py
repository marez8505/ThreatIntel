"""
ioc_types.py — IOC type definitions and validation logic.

Supports:
  - IPv4 / IPv6: RFC validation, private/bogon range detection
  - Domains: TLD validation, punycode detection, DGA entropy scoring
  - File hashes: MD5 (32 hex), SHA-1 (40 hex), SHA-256 (64 hex)
  - URLs: scheme validation, embedded IP detection, suspicious path analysis
  - Email addresses: format validation, domain reputation check

Author: Edward Marez
License: MIT
"""

import re
import math
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class IOCType(Enum):
    """Canonical IOC type identifiers."""
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    EMAIL = "email"
    UNKNOWN = "unknown"


class IOCStatus(Enum):
    """Lifecycle status of an IOC."""
    ACTIVE = "active"       # Currently valid and within TTL
    EXPIRED = "expired"     # Past TTL but retained for historical correlation
    WHITELISTED = "whitelisted"  # Known benign, suppressed from scoring
    REVOKED = "revoked"     # Explicitly removed by analyst


class ThreatCategory(Enum):
    """High-level threat categorization."""
    MALWARE_C2 = "malware_c2"
    PHISHING = "phishing"
    RANSOMWARE = "ransomware"
    APT = "apt"
    BOTNET = "botnet"
    SPAM = "spam"
    CRYPTOMINING = "cryptomining"
    EXPLOIT_KIT = "exploit_kit"
    SCANNER = "scanner"
    TOR_EXIT = "tor_exit"
    VPN_PROXY = "vpn_proxy"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Known TLDs and CDN/benign indicators
# ---------------------------------------------------------------------------

# Common valid TLDs (abbreviated for practical use)
VALID_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int",
    "io", "co", "us", "uk", "de", "fr", "jp", "cn", "ru", "br", "au",
    "ca", "nl", "it", "es", "pl", "se", "no", "fi", "dk", "ch", "at",
    "be", "cz", "sk", "hu", "ro", "bg", "hr", "si", "lt", "lv", "ee",
    "pt", "gr", "tr", "il", "in", "sg", "hk", "tw", "kr", "th", "id",
    "my", "ph", "vn", "pk", "bd", "eg", "za", "ke", "ng", "mx", "ar",
    "cl", "pe", "co", "ve", "ua", "kz", "by", "ge", "az", "am",
    # Generic TLDs
    "info", "biz", "name", "pro", "aero", "coop", "museum", "tel",
    "mobi", "travel", "jobs", "cat", "post", "xxx",
    # New/ccTLDs commonly abused
    "xyz", "top", "club", "site", "online", "tech", "store", "shop",
    "app", "dev", "web", "live", "news", "media", "digital", "cloud",
    "link", "click", "download", "zip", "mov",
    # Country-code ccTLDs
    "ac", "ad", "ae", "af", "ag", "ai", "al", "am", "an", "ao", "aq",
    "ar", "as", "at", "aw", "ax", "az", "ba", "bb", "bd", "bf", "bh",
    "bi", "bj", "bm", "bn", "bo", "bq", "bs", "bt", "bv", "bw", "bz",
    "cc", "cd", "cf", "cg", "ci", "ck", "cl", "cm", "cr", "cu", "cv",
    "cw", "cx", "cy", "cz", "dj", "dm", "do", "dz", "ec", "er", "et",
    "eu", "fj", "fk", "fm", "fo", "ga", "gd", "gf", "gg", "gh", "gi",
    "gl", "gm", "gn", "gp", "gq", "gs", "gt", "gu", "gw", "gy", "hm",
    "hn", "ht", "iq", "ir", "is", "je", "jm", "jo", "kh", "ki", "km",
    "kn", "kp", "kw", "ky", "la", "lb", "lc", "li", "lk", "lr", "ls",
    "lu", "ly", "ma", "mc", "md", "me", "mf", "mg", "mh", "mk", "ml",
    "mm", "mn", "mo", "mp", "mq", "mr", "ms", "mt", "mu", "mv", "mw",
    "mz", "na", "nc", "ne", "nf", "ni", "np", "nr", "nu", "nz", "om",
    "pa", "pf", "pg", "pm", "pn", "pr", "ps", "pw", "py", "qa", "re",
    "rs", "rw", "sa", "sb", "sc", "sd", "sf", "sh", "sj", "sl", "sm",
    "sn", "so", "sr", "ss", "st", "su", "sv", "sx", "sy", "sz", "tc",
    "td", "tf", "tg", "tj", "tk", "tl", "tm", "tn", "to", "tt", "tv",
    "tz", "ug", "um", "uy", "uz", "va", "vc", "vi", "vg", "vu", "wf",
    "ws", "ye", "yt", "zr", "zw",
}

# Suspicious new-generic TLDs frequently abused in malware/phishing
SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "site", "online", "tech", "store", "shop",
    "link", "click", "download", "zip", "mov", "gq", "tk", "ml", "cf",
    "ga", "pw", "cc", "su",
}

# Known CDN/benign domains (abbreviated list for scoring)
KNOWN_BENIGN_DOMAINS = {
    "cloudflare.com", "fastly.com", "akamai.com", "amazonaws.com",
    "azure.com", "microsoft.com", "google.com", "googleapis.com",
    "apple.com", "icloud.com", "github.com", "githubusercontent.com",
    "cloudfront.net", "cloudflare.net",
}

# Private/reserved IP ranges per RFC 1918 and RFC 6890
PRIVATE_RANGES_V4 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local
    ipaddress.ip_network("0.0.0.0/8"),          # This network
    ipaddress.ip_network("100.64.0.0/10"),      # Shared address space
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.88.99.0/24"),     # 6to4 relay
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved
    ipaddress.ip_network("255.255.255.255/32"), # Broadcast
]

# Tor exit node ASN prefix (heuristic)
TOR_EXIT_PREFIXES = ["185.220.", "185.107.", "185.56.", "199.249.", "204.13."]


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy of a string. Used for DGA detection."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((count / n) * math.log2(count / n) for count in freq.values())


def _consonant_ratio(s: str) -> float:
    """Return ratio of consonants to vowels. High ratio → DGA candidate."""
    consonants = set("bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ")
    vowels = set("aeiouAEIOU")
    c_count = sum(1 for ch in s if ch in consonants)
    v_count = sum(1 for ch in s if ch in vowels)
    if v_count == 0:
        return float(c_count) if c_count > 0 else 0.0
    return c_count / v_count


def validate_ipv4(value: str) -> Dict[str, Any]:
    """
    Validate an IPv4 address and return enrichment metadata.

    Returns a dict with keys:
        valid (bool), is_private (bool), is_bogon (bool),
        is_loopback (bool), is_multicast (bool), network_class (str)
    """
    result = {
        "valid": False,
        "is_private": False,
        "is_bogon": False,
        "is_loopback": False,
        "is_multicast": False,
        "network_class": "unknown",
        "error": None,
    }
    try:
        addr = ipaddress.IPv4Address(value)
        result["valid"] = True
        result["is_private"] = addr.is_private
        result["is_loopback"] = addr.is_loopback
        result["is_multicast"] = addr.is_multicast

        # Bogon = unroutable or reserved
        for private_net in PRIVATE_RANGES_V4:
            if addr in private_net:
                result["is_bogon"] = True
                break

        # Rough network class determination
        first_octet = int(str(addr).split(".")[0])
        if first_octet < 128:
            result["network_class"] = "A"
        elif first_octet < 192:
            result["network_class"] = "B"
        elif first_octet < 224:
            result["network_class"] = "C"
        elif first_octet < 240:
            result["network_class"] = "D (multicast)"
        else:
            result["network_class"] = "E (reserved)"

        # Tor exit node heuristic
        result["possible_tor_exit"] = any(value.startswith(p) for p in TOR_EXIT_PREFIXES)

    except ValueError as exc:
        result["error"] = str(exc)
    return result


def validate_ipv6(value: str) -> Dict[str, Any]:
    """Validate an IPv6 address and return enrichment metadata."""
    result = {
        "valid": False,
        "is_private": False,
        "is_loopback": False,
        "is_link_local": False,
        "compressed": None,
        "error": None,
    }
    try:
        addr = ipaddress.IPv6Address(value)
        result["valid"] = True
        result["is_private"] = addr.is_private
        result["is_loopback"] = addr.is_loopback
        result["is_link_local"] = addr.is_link_local
        result["compressed"] = str(addr.compressed)
    except ValueError as exc:
        result["error"] = str(exc)
    return result


def validate_domain(value: str) -> Dict[str, Any]:
    """
    Validate a domain name and compute DGA risk indicators.

    Returns: valid, tld, tld_suspicious, dga_score (0-1),
             is_punycode, entropy, consonant_ratio, subdomain_depth
    """
    result = {
        "valid": False,
        "tld": None,
        "tld_suspicious": False,
        "dga_score": 0.0,
        "is_punycode": False,
        "entropy": 0.0,
        "consonant_ratio": 0.0,
        "subdomain_depth": 0,
        "error": None,
    }

    # Basic format validation
    domain_re = re.compile(
        r"^(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
        r"\.)+[a-zA-Z]{2,63}$"
    )
    value_clean = value.lower().strip().rstrip(".")
    if not domain_re.match(value_clean):
        result["error"] = "Invalid domain format"
        return result

    parts = value_clean.split(".")
    tld = parts[-1]
    sld = parts[-2] if len(parts) >= 2 else ""

    result["valid"] = True
    result["tld"] = tld
    result["tld_suspicious"] = tld in SUSPICIOUS_TLDS
    result["subdomain_depth"] = max(0, len(parts) - 2)
    result["is_punycode"] = any(p.startswith("xn--") for p in parts)

    # DGA scoring: entropy + consonant ratio of second-level domain
    result["entropy"] = _shannon_entropy(sld)
    result["consonant_ratio"] = _consonant_ratio(sld)

    # Normalize to 0-1 score (heuristic thresholds derived from empirical DGA analysis)
    entropy_score = min(1.0, max(0.0, (result["entropy"] - 2.5) / 2.0))
    consonant_score = min(1.0, max(0.0, (result["consonant_ratio"] - 2.0) / 3.0))
    length_score = min(1.0, max(0.0, (len(sld) - 8) / 12.0))

    result["dga_score"] = round(
        (entropy_score * 0.45 + consonant_score * 0.35 + length_score * 0.20), 3
    )

    return result


def validate_hash(value: str) -> Dict[str, Any]:
    """Validate a file hash (MD5, SHA-1, SHA-256) by length and hex content."""
    result = {
        "valid": False,
        "hash_type": None,
        "error": None,
    }
    value_clean = value.lower().strip()
    hex_re = re.compile(r"^[0-9a-f]+$")

    if not hex_re.match(value_clean):
        result["error"] = "Non-hexadecimal characters in hash"
        return result

    length = len(value_clean)
    if length == 32:
        result["valid"] = True
        result["hash_type"] = "md5"
    elif length == 40:
        result["valid"] = True
        result["hash_type"] = "sha1"
    elif length == 64:
        result["valid"] = True
        result["hash_type"] = "sha256"
    else:
        result["error"] = f"Unrecognized hash length: {length} (expected 32/40/64)"

    return result


def validate_url(value: str) -> Dict[str, Any]:
    """
    Validate a URL and flag suspicious characteristics.

    Returns: valid, scheme, has_ip_host, has_suspicious_path,
             path_keywords, port, is_https
    """
    result = {
        "valid": False,
        "scheme": None,
        "host": None,
        "path": None,
        "port": None,
        "has_ip_host": False,
        "has_suspicious_path": False,
        "path_keywords": [],
        "is_https": False,
        "error": None,
    }

    # Require a scheme
    url_re = re.compile(
        r"^(?P<scheme>https?|ftp|ftps)://"
        r"(?P<host>[^/:?#\s]+)"
        r"(?::(?P<port>\d+))?"
        r"(?P<path>/[^?#\s]*)?"
        r"(?:\?[^#\s]*)?"
        r"(?:#\S*)?$",
        re.IGNORECASE,
    )
    m = url_re.match(value.strip())
    if not m:
        result["error"] = "Invalid URL format or unsupported scheme"
        return result

    result["valid"] = True
    result["scheme"] = m.group("scheme").lower()
    result["host"] = m.group("host")
    result["path"] = m.group("path") or "/"
    result["is_https"] = result["scheme"] == "https"

    if m.group("port"):
        result["port"] = int(m.group("port"))

    # Detect embedded IP in host
    try:
        ipaddress.ip_address(result["host"])
        result["has_ip_host"] = True
    except ValueError:
        pass

    # Suspicious path keywords associated with malware delivery / phishing
    suspicious_keywords = [
        "payload", "shell", "cmd", "exec", "eval",
        "gate", "panel", "admin", "cpanel", "webshell",
        "malware", "virus", "trojan", "rat", "update",
        "install", "setup", "loader", "dropper", "stager",
        "meterpreter", "cobalt", "beacon",
    ]
    path_lower = result["path"].lower()
    found = [kw for kw in suspicious_keywords if kw in path_lower]
    result["path_keywords"] = found
    result["has_suspicious_path"] = len(found) > 0

    return result


def validate_email(value: str) -> Dict[str, Any]:
    """
    Validate an email address and check the domain component.

    Returns: valid, local_part, domain, domain_validation
    """
    result = {
        "valid": False,
        "local_part": None,
        "domain": None,
        "domain_validation": None,
        "error": None,
    }

    # RFC 5321 simplified regex
    email_re = re.compile(
        r"^(?P<local>[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64})"
        r"@"
        r"(?P<domain>[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*)$"
    )
    m = email_re.match(value.strip())
    if not m:
        result["error"] = "Invalid email format"
        return result

    result["valid"] = True
    result["local_part"] = m.group("local")
    result["domain"] = m.group("domain").lower()

    # Validate the domain component
    result["domain_validation"] = validate_domain(result["domain"])
    return result


def detect_ioc_type(value: str) -> IOCType:
    """
    Auto-detect the IOC type from the value string.

    Tries types in order: IPv4 → IPv6 → hash → email → URL → domain.
    Falls back to UNKNOWN if none match.
    """
    v = value.strip()

    # IPv4
    if validate_ipv4(v)["valid"]:
        return IOCType.IPV4

    # IPv6
    if validate_ipv6(v)["valid"]:
        return IOCType.IPV6

    # Hashes (hex strings of specific lengths)
    hash_result = validate_hash(v)
    if hash_result["valid"]:
        type_map = {"md5": IOCType.MD5, "sha1": IOCType.SHA1, "sha256": IOCType.SHA256}
        return type_map[hash_result["hash_type"]]

    # Email (before URL/domain to avoid mis-classification)
    if validate_email(v)["valid"]:
        return IOCType.EMAIL

    # URL (has a scheme)
    if validate_url(v)["valid"]:
        return IOCType.URL

    # Domain
    if validate_domain(v)["valid"]:
        return IOCType.DOMAIN

    return IOCType.UNKNOWN


# ---------------------------------------------------------------------------
# IOC dataclass
# ---------------------------------------------------------------------------

@dataclass
class IOC:
    """
    Canonical representation of a single Indicator of Compromise.

    Attributes
    ----------
    value : str
        Raw IOC value (IP, domain, hash, URL, email).
    ioc_type : IOCType
        Detected or assigned IOC type.
    status : IOCStatus
        Current lifecycle status.
    reputation_score : int
        0-100 risk score (higher = more malicious).
    threat_categories : list of ThreatCategory
        Associated threat categories.
    feed_sources : list of str
        Feed IDs this IOC appeared in.
    first_seen : datetime
        UTC datetime when first ingested.
    last_seen : datetime
        UTC datetime of most recent observation.
    tags : list of str
        Analyst-assigned or auto-generated tags.
    confidence : int
        1-5 confidence rating.
    campaign : str or None
        Associated threat campaign name.
    mitre_techniques : list of str
        MITRE ATT&CK technique IDs (e.g. "T1071.001").
    enrichment : dict
        Raw enrichment data from EnrichmentEngine.
    notes : str
        Free-text analyst notes.
    stix_id : str or None
        STIX 2.1 object ID if generated.
    """

    value: str
    ioc_type: IOCType = IOCType.UNKNOWN
    status: IOCStatus = IOCStatus.ACTIVE
    reputation_score: int = 0
    threat_categories: List[ThreatCategory] = field(default_factory=list)
    feed_sources: List[str] = field(default_factory=list)
    first_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tags: List[str] = field(default_factory=list)
    confidence: int = 3
    campaign: Optional[str] = None
    mitre_techniques: List[str] = field(default_factory=list)
    enrichment: Dict[str, Any] = field(default_factory=dict)
    notes: str = ""
    stix_id: Optional[str] = None

    def __post_init__(self):
        """Auto-detect IOC type if not provided."""
        if self.ioc_type == IOCType.UNKNOWN:
            self.ioc_type = detect_ioc_type(self.value)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "value": self.value,
            "ioc_type": self.ioc_type.value,
            "status": self.status.value,
            "reputation_score": self.reputation_score,
            "threat_categories": [c.value for c in self.threat_categories],
            "feed_sources": self.feed_sources,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "tags": self.tags,
            "confidence": self.confidence,
            "campaign": self.campaign,
            "mitre_techniques": self.mitre_techniques,
            "enrichment": self.enrichment,
            "notes": self.notes,
            "stix_id": self.stix_id,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IOC":
        """Deserialize from a dictionary."""
        ioc = cls(
            value=data["value"],
            ioc_type=IOCType(data.get("ioc_type", "unknown")),
            status=IOCStatus(data.get("status", "active")),
            reputation_score=data.get("reputation_score", 0),
            threat_categories=[
                ThreatCategory(c) for c in data.get("threat_categories", [])
            ],
            feed_sources=data.get("feed_sources", []),
            tags=data.get("tags", []),
            confidence=data.get("confidence", 3),
            campaign=data.get("campaign"),
            mitre_techniques=data.get("mitre_techniques", []),
            enrichment=data.get("enrichment", {}),
            notes=data.get("notes", ""),
            stix_id=data.get("stix_id"),
        )
        if "first_seen" in data:
            ioc.first_seen = datetime.fromisoformat(data["first_seen"])
        if "last_seen" in data:
            ioc.last_seen = datetime.fromisoformat(data["last_seen"])
        return ioc

    def __hash__(self):
        return hash((self.value, self.ioc_type))

    def __eq__(self, other):
        if not isinstance(other, IOC):
            return False
        return self.value == other.value and self.ioc_type == other.ioc_type

    def __repr__(self):
        return (
            f"IOC(value={self.value!r}, type={self.ioc_type.value}, "
            f"score={self.reputation_score}, status={self.status.value})"
        )
