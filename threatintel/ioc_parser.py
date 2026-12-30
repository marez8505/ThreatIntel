"""
ioc_parser.py — Multi-format IOC feed parser.

Supported formats:
  - Plain text (.txt): one IOC per line, comments with '#'
  - CSV (.csv): auto-detects IOC column by header or content scan
  - JSON (.json): flat list, list-of-objects, or nested feed structures
  - STIX 2.1 (.json bundles): extracts indicators from bundle objects
  - OpenIOC (.xml / .ioc): extracts IndicatorItem elements

Author: Edward Marez
License: MIT
"""

import csv
import io
import json
import re
import defusedxml.ElementTree as ET
from defusedxml.common import DefusedXmlException
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .ioc_types import IOC, IOCType, ThreatCategory, detect_ioc_type


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------

def detect_format(path: str) -> str:
    """
    Infer feed format from file extension and content sniffing.

    Returns one of: 'text', 'csv', 'json', 'stix', 'openioc'
    """
    p = Path(path)
    ext = p.suffix.lower()

    if ext in (".ioc",):
        return "openioc"
    if ext in (".txt", ".lst", ".list"):
        return "text"
    if ext == ".csv":
        return "csv"
    if ext in (".json", ".jsonl"):
        # Peek inside to distinguish STIX from generic JSON
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                head = fh.read(512)
            if '"type"' in head and '"bundle"' in head:
                return "stix"
        except OSError:
            pass
        return "json"
    if ext in (".xml",):
        return "openioc"

    # Content sniffing fallback
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(256).strip()
        if head.startswith("{") or head.startswith("["):
            if '"type"' in head and '"bundle"' in head:
                return "stix"
            return "json"
        if head.startswith("<"):
            return "openioc"
    except OSError:
        pass

    return "text"


# ---------------------------------------------------------------------------
# Per-format parsers
# ---------------------------------------------------------------------------

class ParsedFeedResult:
    """Container for parsed IOC list + feed metadata."""

    def __init__(self, feed_id: str, iocs: List[IOC], metadata: Dict[str, Any]):
        self.feed_id = feed_id
        self.iocs = iocs
        self.metadata = metadata  # campaign, description, confidence, etc.

    def __len__(self):
        return len(self.iocs)

    def __repr__(self):
        return f"ParsedFeedResult(feed_id={self.feed_id!r}, ioc_count={len(self.iocs)})"


def _make_ioc(
    value: str,
    feed_id: str,
    campaign: Optional[str] = None,
    tags: Optional[List[str]] = None,
    confidence: int = 3,
    threat_categories: Optional[List[ThreatCategory]] = None,
    ioc_type: Optional[IOCType] = None,
    first_seen: Optional[datetime] = None,
    last_seen: Optional[datetime] = None,
) -> Optional[IOC]:
    """
    Construct an IOC object from a raw value string.
    Returns None if the value cannot be classified.
    """
    value = value.strip()
    if not value or value.startswith("#"):
        return None

    detected_type = ioc_type if ioc_type else detect_ioc_type(value)
    if detected_type == IOCType.UNKNOWN:
        return None

    now = datetime.now(timezone.utc)
    ioc = IOC(
        value=value,
        ioc_type=detected_type,
        feed_sources=[feed_id],
        campaign=campaign,
        tags=tags or [],
        confidence=confidence,
        threat_categories=threat_categories or [],
        first_seen=first_seen or now,
        last_seen=last_seen or now,
    )
    return ioc


def parse_text(
    path: str,
    feed_id: str,
    campaign: Optional[str] = None,
    confidence: int = 3,
) -> ParsedFeedResult:
    """
    Parse a plain-text IOC feed (one value per line, '#' comments stripped).
    """
    iocs: List[IOC] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            ioc = _make_ioc(line, feed_id, campaign=campaign, confidence=confidence)
            if ioc:
                iocs.append(ioc)

    return ParsedFeedResult(feed_id, iocs, {"format": "text", "source_file": path})


def parse_csv(
    path: str,
    feed_id: str,
    campaign: Optional[str] = None,
    confidence: int = 3,
) -> ParsedFeedResult:
    """
    Parse a CSV IOC feed.

    Column detection priority:
    1. Headers named: ioc, indicator, value, ip, domain, hash, url, email
    2. First column whose majority of values pass IOC type detection
    """
    iocs: List[IOC] = []
    metadata: Dict[str, Any] = {"format": "csv", "source_file": path}

    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        sample = fh.read(4096)
        fh.seek(0)

        dialect = csv.Sniffer().sniff(sample, delimiters=",\t|")
        reader = csv.DictReader(fh, dialect=dialect)
        rows = list(reader)

    if not rows:
        return ParsedFeedResult(feed_id, [], metadata)

    # Determine which column holds the IOC value
    headers = [h.lower().strip() for h in rows[0].keys()]
    ioc_col = None

    priority_names = [
        "ioc", "indicator", "value", "ip", "ip_address", "domain", "fqdn",
        "hash", "md5", "sha1", "sha256", "url", "email", "observable",
    ]
    for pname in priority_names:
        for h in headers:
            if h == pname or pname in h:
                ioc_col = list(rows[0].keys())[headers.index(h)]
                break
        if ioc_col:
            break

    # Fallback: scan columns for IOC-like values
    if not ioc_col:
        orig_headers = list(rows[0].keys())
        for col in orig_headers:
            hits = sum(
                1 for row in rows[:20]
                if detect_ioc_type(row.get(col, "").strip()) != IOCType.UNKNOWN
            )
            if hits >= max(1, len(rows[:20]) // 2):
                ioc_col = col
                break

    if not ioc_col:
        # Last resort: first column
        ioc_col = list(rows[0].keys())[0] if rows[0] else None

    if not ioc_col:
        return ParsedFeedResult(feed_id, [], metadata)

    # Map optional columns
    col_map = {h.lower(): h for h in rows[0].keys()}

    def get_col(row, *candidates):
        for c in candidates:
            if c in col_map:
                return row.get(col_map[c], "").strip()
        return ""

    for row in rows:
        raw_value = row.get(ioc_col, "").strip()
        if not raw_value:
            continue

        # Extract optional fields
        row_campaign = get_col(row, "campaign", "threat_actor", "actor") or campaign
        row_tags_raw = get_col(row, "tags", "tag", "labels", "label")
        row_tags = [t.strip() for t in re.split(r"[;|,]", row_tags_raw) if t.strip()]

        confidence_raw = get_col(row, "confidence", "conf")
        try:
            row_confidence = int(float(confidence_raw)) if confidence_raw else confidence
            row_confidence = max(1, min(5, row_confidence))
        except ValueError:
            row_confidence = confidence

        threat_raw = get_col(row, "threat_type", "category", "type", "malware_type")
        threat_cats = _map_threat_category(threat_raw)

        # Parse dates if present
        first_seen = _parse_datetime(get_col(row, "first_seen", "first_observed", "date_added"))
        last_seen = _parse_datetime(get_col(row, "last_seen", "last_observed", "date_updated"))

        ioc = _make_ioc(
            raw_value,
            feed_id,
            campaign=row_campaign,
            tags=row_tags,
            confidence=row_confidence,
            threat_categories=threat_cats,
            first_seen=first_seen,
            last_seen=last_seen,
        )
        if ioc:
            iocs.append(ioc)

    metadata["columns_detected"] = list(rows[0].keys()) if rows else []
    metadata["ioc_column"] = ioc_col
    return ParsedFeedResult(feed_id, iocs, metadata)


def parse_json(
    path: str,
    feed_id: str,
    campaign: Optional[str] = None,
    confidence: int = 3,
) -> ParsedFeedResult:
    """
    Parse a generic JSON IOC feed.

    Handles:
    - Flat list of strings: ["1.2.3.4", "evil.com", ...]
    - List of objects: [{"ioc": "1.2.3.4", "type": "ip", ...}, ...]
    - Wrapped object: {"indicators": [...], "iocs": [...], "data": [...]}
    """
    iocs: List[IOC] = []
    metadata: Dict[str, Any] = {"format": "json", "source_file": path}

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)

    # Extract feed-level metadata
    if isinstance(data, dict):
        metadata["feed_name"] = data.get("name") or data.get("title") or feed_id
        metadata["description"] = data.get("description", "")
        metadata["author"] = data.get("author") or data.get("publisher", "")
        campaign = campaign or data.get("campaign") or data.get("threat_actor")

        # Find the indicators array
        for key in ("indicators", "iocs", "data", "results", "objects", "items"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            if not isinstance(data, list):
                data = []

    if isinstance(data, list):
        for item in data:
            if isinstance(item, str):
                ioc = _make_ioc(item, feed_id, campaign=campaign, confidence=confidence)
                if ioc:
                    iocs.append(ioc)
            elif isinstance(item, dict):
                # Find the IOC value
                raw_value = (
                    item.get("ioc") or item.get("indicator") or item.get("value")
                    or item.get("ip") or item.get("domain") or item.get("url")
                    or item.get("hash") or item.get("email") or item.get("observable")
                    or ""
                )
                raw_value = str(raw_value).strip()
                if not raw_value:
                    continue

                item_campaign = item.get("campaign") or item.get("threat_actor") or campaign
                item_tags_raw = item.get("tags") or item.get("labels") or []
                if isinstance(item_tags_raw, str):
                    item_tags = [t.strip() for t in re.split(r"[;|,]", item_tags_raw) if t.strip()]
                else:
                    item_tags = [str(t) for t in item_tags_raw]

                conf_raw = item.get("confidence") or item.get("conf") or confidence
                try:
                    item_confidence = max(1, min(5, int(float(str(conf_raw)))))
                except (ValueError, TypeError):
                    item_confidence = confidence

                threat_raw = item.get("threat_type") or item.get("category") or item.get("type") or ""
                threat_cats = _map_threat_category(str(threat_raw))

                first_seen = _parse_datetime(
                    item.get("first_seen") or item.get("first_observed") or item.get("date_added")
                )
                last_seen = _parse_datetime(
                    item.get("last_seen") or item.get("last_observed") or item.get("date_updated")
                )

                ioc = _make_ioc(
                    raw_value,
                    feed_id,
                    campaign=item_campaign,
                    tags=item_tags,
                    confidence=item_confidence,
                    threat_categories=threat_cats,
                    first_seen=first_seen,
                    last_seen=last_seen,
                )
                if ioc:
                    iocs.append(ioc)

    return ParsedFeedResult(feed_id, iocs, metadata)


def parse_stix(
    path: str,
    feed_id: str,
    confidence: int = 4,
) -> ParsedFeedResult:
    """
    Parse a STIX 2.1 bundle JSON file.

    Extracts:
    - indicator objects → IOC values from STIX patterns
    - malware objects → tags/campaign enrichment
    - attack-pattern objects → MITRE technique IDs
    - Relationships to associate indicators with malware/techniques
    """
    iocs: List[IOC] = []
    metadata: Dict[str, Any] = {"format": "stix", "source_file": path}

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        bundle = json.load(fh)

    if bundle.get("type") != "bundle":
        raise ValueError(f"Not a STIX bundle: {path}")

    objects = bundle.get("objects", [])
    metadata["object_count"] = len(objects)

    # Index non-indicator objects for relationship resolution
    malware_by_id: Dict[str, Dict] = {}
    attack_pattern_by_id: Dict[str, Dict] = {}
    relationships: List[Dict] = []

    for obj in objects:
        obj_type = obj.get("type", "")
        obj_id = obj.get("id", "")
        if obj_type == "malware":
            malware_by_id[obj_id] = obj
        elif obj_type == "attack-pattern":
            attack_pattern_by_id[obj_id] = obj
        elif obj_type == "relationship":
            relationships.append(obj)

    # Build indicator → malware/attack-pattern mapping via relationships
    indicator_malware_map: Dict[str, List[str]] = {}
    indicator_technique_map: Dict[str, List[str]] = {}

    for rel in relationships:
        src = rel.get("source_ref", "")
        tgt = rel.get("target_ref", "")
        rel_type = rel.get("relationship_type", "")

        if src.startswith("indicator--"):
            if tgt.startswith("malware--"):
                indicator_malware_map.setdefault(src, []).append(tgt)
            elif tgt.startswith("attack-pattern--"):
                indicator_technique_map.setdefault(src, []).append(tgt)

    # Parse indicator objects
    for obj in objects:
        if obj.get("type") != "indicator":
            continue

        indicator_id = obj.get("id", "")
        pattern = obj.get("pattern", "")
        labels = obj.get("labels", [])
        name = obj.get("name", "")
        confidence_stix = obj.get("confidence", 50)  # STIX confidence 0-100

        # Convert STIX confidence (0-100) to our 1-5 scale
        stix_conf = max(1, min(5, int(confidence_stix / 20) + 1))

        valid_from_str = obj.get("valid_from", "")
        valid_until_str = obj.get("valid_until", "")
        first_seen = _parse_datetime(valid_from_str)
        last_seen = _parse_datetime(valid_until_str) or first_seen

        # Extract IOC value(s) from STIX pattern
        extracted = _extract_from_stix_pattern(pattern)

        # Resolve associated malware names (for campaign/tags)
        campaign_names = []
        malware_tags = []
        for mal_id in indicator_malware_map.get(indicator_id, []):
            mal = malware_by_id.get(mal_id, {})
            mal_name = mal.get("name", "")
            if mal_name:
                campaign_names.append(mal_name)
                malware_tags.append(f"malware:{mal_name.lower().replace(' ', '_')}")

        # Resolve MITRE techniques
        mitre_techniques = []
        for ap_id in indicator_technique_map.get(indicator_id, []):
            ap = attack_pattern_by_id.get(ap_id, {})
            for ext_ref in ap.get("external_references", []):
                if ext_ref.get("source_name") == "mitre-attack":
                    mitre_techniques.append(ext_ref.get("external_id", ""))

        campaign = campaign_names[0] if campaign_names else None
        tags = list(set(labels + malware_tags + (["name:" + name] if name else [])))
        threat_cats = [_map_threat_from_labels(labels)]

        for ioc_type, ioc_value in extracted:
            ioc = _make_ioc(
                ioc_value,
                feed_id,
                campaign=campaign,
                tags=tags,
                confidence=stix_conf,
                ioc_type=ioc_type,
                first_seen=first_seen,
                last_seen=last_seen,
            )
            if ioc:
                ioc.mitre_techniques = mitre_techniques
                ioc.stix_id = indicator_id
                if threat_cats and threat_cats[0] is not None:
                    ioc.threat_categories = [threat_cats[0]]
                iocs.append(ioc)

    malware_names = [m.get("name", "") for m in malware_by_id.values()]
    metadata["malware_families"] = [n for n in malware_names if n]
    metadata["indicator_count"] = sum(1 for o in objects if o.get("type") == "indicator")
    metadata["relationship_count"] = len(relationships)

    return ParsedFeedResult(feed_id, iocs, metadata)


def parse_openioc(
    path: str,
    feed_id: str,
    confidence: int = 3,
) -> ParsedFeedResult:
    """
    Parse an OpenIOC XML file (Mandiant/FireEye format).

    Extracts IndicatorItem elements with these contexts:
    - Network/DNS_Name → DOMAIN
    - Network/IP_Address → IPV4
    - FileItem/Md5sum, Sha1sum, Sha256sum → hash types
    - Network/URL → URL
    """
    iocs: List[IOC] = []
    metadata: Dict[str, Any] = {"format": "openioc", "source_file": path}

    try:
        # defusedxml blocks external entities and exponential entity expansion
        # (XXE / billion laughs) while keeping the ElementTree API.
        tree = ET.parse(path)
        root = tree.getroot()
    except (ET.ParseError, DefusedXmlException) as exc:
        raise ValueError(f"OpenIOC XML parse error: {exc}") from exc

    # Handle namespace
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"

    def tag(name: str) -> str:
        return f"{ns}{name}"

    # Extract metadata from <ioc> header
    metadata["ioc_name"] = root.findtext(f"{tag('short_description')}") or ""
    metadata["description"] = root.findtext(f"{tag('description')}") or ""

    context_type_map = {
        "network/dns_name": IOCType.DOMAIN,
        "network/dns_name_queried": IOCType.DOMAIN,
        "network/ip_address": IOCType.IPV4,
        "network/url": IOCType.URL,
        "fileitem/md5sum": IOCType.MD5,
        "fileitem/sha1sum": IOCType.SHA1,
        "fileitem/sha256sum": IOCType.SHA256,
        "email/from": IOCType.EMAIL,
        "email/subject": IOCType.UNKNOWN,  # skip
    }

    # Find all IndicatorItem elements (namespace-agnostic search)
    all_elements = list(root.iter())
    for elem in all_elements:
        local_name = elem.tag.split("}")[-1].lower() if "}" in elem.tag else elem.tag.lower()
        if local_name != "indicatoritem":
            continue

        context_elem = None
        content_elem = None
        for child in elem:
            child_local = child.tag.split("}")[-1].lower() if "}" in child.tag else child.tag.lower()
            if child_local == "context":
                context_elem = child
            elif child_local == "content":
                content_elem = child

        if context_elem is None or content_elem is None:
            continue

        context_doc = (context_elem.get("document", "") + "/" + context_elem.get("search", "")).lower()
        content_type = content_elem.get("type", "").lower()
        content_value = (content_elem.text or "").strip()

        if not content_value:
            continue

        # Map context to IOC type
        ioc_type = IOCType.UNKNOWN
        for key, val in context_type_map.items():
            if key in context_doc:
                ioc_type = val
                break

        if ioc_type == IOCType.UNKNOWN:
            ioc_type = detect_ioc_type(content_value)

        if ioc_type == IOCType.UNKNOWN:
            continue

        ioc = _make_ioc(
            content_value,
            feed_id,
            confidence=confidence,
            ioc_type=ioc_type,
        )
        if ioc:
            iocs.append(ioc)

    return ParsedFeedResult(feed_id, iocs, metadata)


# ---------------------------------------------------------------------------
# STIX pattern extraction
# ---------------------------------------------------------------------------

# Regex patterns to extract values from STIX indicator patterns
_STIX_PATTERN_EXTRACTORS: List[Tuple[re.Pattern, IOCType]] = [
    # IPv4: [ipv4-addr:value = '1.2.3.4']
    (re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'", re.IGNORECASE), IOCType.IPV4),
    # IPv6: [ipv6-addr:value = '::1']
    (re.compile(r"ipv6-addr:value\s*=\s*'([^']+)'", re.IGNORECASE), IOCType.IPV6),
    # Domain: [domain-name:value = 'evil.com']
    (re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.IGNORECASE), IOCType.DOMAIN),
    # URL: [url:value = 'http://...']
    (re.compile(r"url:value\s*=\s*'([^']+)'", re.IGNORECASE), IOCType.URL),
    # File hash MD5: [file:hashes.'MD5' = 'abc...']
    (re.compile(r"file:hashes\.'MD5'\s*=\s*'([0-9a-fA-F]{32})'", re.IGNORECASE), IOCType.MD5),
    # File hash SHA-1
    (re.compile(r"file:hashes\.'SHA-1'\s*=\s*'([0-9a-fA-F]{40})'", re.IGNORECASE), IOCType.SHA1),
    # File hash SHA-256
    (re.compile(r"file:hashes\.'SHA-256'\s*=\s*'([0-9a-fA-F]{64})'", re.IGNORECASE), IOCType.SHA256),
    # Email: [email-message:from_ref.value = 'attacker@evil.com']
    (re.compile(r"email-addr:value\s*=\s*'([^']+)'", re.IGNORECASE), IOCType.EMAIL),
]


def _extract_from_stix_pattern(pattern: str) -> List[Tuple[IOCType, str]]:
    """Extract (IOCType, value) pairs from a STIX 2.1 indicator pattern string."""
    results = []
    for regex, ioc_type in _STIX_PATTERN_EXTRACTORS:
        for m in regex.finditer(pattern):
            results.append((ioc_type, m.group(1).strip()))
    return results


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _parse_datetime(value: Any) -> Optional[datetime]:
    """Parse a datetime string or None into a timezone-aware datetime."""
    if not value:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    s = str(value).strip()
    formats = [
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%m/%d/%Y",
        "%d/%m/%Y",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def _map_threat_category(raw: str) -> List[ThreatCategory]:
    """Map a raw string to a list of ThreatCategory values."""
    if not raw:
        return []
    raw_lower = raw.lower()
    mapping = {
        "malware": ThreatCategory.MALWARE_C2,
        "c2": ThreatCategory.MALWARE_C2,
        "command_and_control": ThreatCategory.MALWARE_C2,
        "c&c": ThreatCategory.MALWARE_C2,
        "phishing": ThreatCategory.PHISHING,
        "credential": ThreatCategory.PHISHING,
        "ransomware": ThreatCategory.RANSOMWARE,
        "apt": ThreatCategory.APT,
        "advanced": ThreatCategory.APT,
        "botnet": ThreatCategory.BOTNET,
        "spam": ThreatCategory.SPAM,
        "miner": ThreatCategory.CRYPTOMINING,
        "crypto": ThreatCategory.CRYPTOMINING,
        "exploit": ThreatCategory.EXPLOIT_KIT,
        "scanner": ThreatCategory.SCANNER,
        "tor": ThreatCategory.TOR_EXIT,
        "vpn": ThreatCategory.VPN_PROXY,
        "proxy": ThreatCategory.VPN_PROXY,
    }
    results = []
    for key, cat in mapping.items():
        if key in raw_lower:
            if cat not in results:
                results.append(cat)
    return results if results else [ThreatCategory.UNKNOWN]


def _map_threat_from_labels(labels: List[str]) -> Optional[ThreatCategory]:
    """Map STIX indicator labels to ThreatCategory."""
    label_map = {
        "malicious-activity": ThreatCategory.MALWARE_C2,
        "phishing": ThreatCategory.PHISHING,
        "ransomware": ThreatCategory.RANSOMWARE,
        "apt": ThreatCategory.APT,
        "botnet": ThreatCategory.BOTNET,
        "spam": ThreatCategory.SPAM,
        "cryptomining": ThreatCategory.CRYPTOMINING,
        "exploit": ThreatCategory.EXPLOIT_KIT,
        "scanner": ThreatCategory.SCANNER,
        "tor": ThreatCategory.TOR_EXIT,
        "anonymization": ThreatCategory.VPN_PROXY,
    }
    for label in (labels or []):
        label_lower = label.lower()
        for key, cat in label_map.items():
            if key in label_lower:
                return cat
    return ThreatCategory.UNKNOWN


# ---------------------------------------------------------------------------
# Public dispatch API
# ---------------------------------------------------------------------------

def parse_feed(
    path: str,
    feed_id: Optional[str] = None,
    fmt: Optional[str] = None,
    confidence: int = 3,
    campaign: Optional[str] = None,
) -> ParsedFeedResult:
    """
    Parse an IOC feed from a file path, auto-detecting format.

    Parameters
    ----------
    path : str
        Path to the feed file.
    feed_id : str, optional
        Identifier for this feed. Defaults to the filename stem.
    fmt : str, optional
        Force a specific format: 'text', 'csv', 'json', 'stix', 'openioc'.
    confidence : int
        Default confidence rating (1-5) for IOCs lacking explicit confidence.
    campaign : str, optional
        Campaign name to associate with IOCs that have no campaign field.

    Returns
    -------
    ParsedFeedResult
        Container with feed_id, list of IOC objects, and metadata dict.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Feed file not found: {path}")

    feed_id = feed_id or p.stem
    fmt = fmt or detect_format(path)

    dispatch = {
        "text": parse_text,
        "csv": lambda path, feed_id, confidence=confidence: parse_csv(
            path, feed_id, campaign=campaign, confidence=confidence
        ),
        "json": lambda path, feed_id, confidence=confidence: parse_json(
            path, feed_id, campaign=campaign, confidence=confidence
        ),
        "stix": lambda path, feed_id, confidence=confidence: parse_stix(
            path, feed_id, confidence=confidence
        ),
        "openioc": lambda path, feed_id, confidence=confidence: parse_openioc(
            path, feed_id, confidence=confidence
        ),
    }

    parser = dispatch.get(fmt)
    if parser is None:
        raise ValueError(f"Unsupported feed format: {fmt!r}")

    return parser(path, feed_id, confidence=confidence)
