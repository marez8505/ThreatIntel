"""
stix_processor.py — STIX 2.1 bundle parser and generator.

Generates and parses valid STIX 2.1 JSON bundles containing:
  - Indicator objects (pattern, valid_from, labels)
  - Malware objects (name, description, malware_types)
  - Attack-Pattern objects (with external references to ATT&CK)
  - Relationship objects (indicator → indicates → malware)
  - Observed-Data objects (with cyber observable data)
  - Identity objects (for tool provenance)

STIX 2.1 spec: https://docs.oasis-open.org/cti/stix/v2.1/

Author: Edward Marez
License: MIT
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .ioc_types import IOC, IOCType, ThreatCategory


# ---------------------------------------------------------------------------
# STIX ID helpers
# ---------------------------------------------------------------------------

def _new_stix_id(obj_type: str) -> str:
    """Generate a new STIX 2.1 object ID."""
    return f"{obj_type}--{uuid.uuid4()}"


def _now_stix() -> str:
    """Return current UTC time in STIX timestamp format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dt_to_stix(dt: Optional[datetime]) -> str:
    """Convert a datetime to STIX timestamp string."""
    if dt is None:
        return _now_stix()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# IOC → STIX pattern conversion
# ---------------------------------------------------------------------------

_TYPE_TO_STIX_PATTERN: Dict[IOCType, str] = {
    IOCType.IPV4: "ipv4-addr:value = '{value}'",
    IOCType.IPV6: "ipv6-addr:value = '{value}'",
    IOCType.DOMAIN: "domain-name:value = '{value}'",
    IOCType.URL: "url:value = '{value}'",
    IOCType.MD5: "[file:hashes.'MD5' = '{value}']",
    IOCType.SHA1: "[file:hashes.'SHA-1' = '{value}']",
    IOCType.SHA256: "[file:hashes.'SHA-256' = '{value}']",
    IOCType.EMAIL: "email-addr:value = '{value}'",
}

_THREAT_CAT_TO_LABELS: Dict[ThreatCategory, List[str]] = {
    ThreatCategory.MALWARE_C2: ["malicious-activity", "malware"],
    ThreatCategory.PHISHING: ["phishing", "malicious-activity"],
    ThreatCategory.RANSOMWARE: ["ransomware", "malicious-activity"],
    ThreatCategory.APT: ["malicious-activity", "apt"],
    ThreatCategory.BOTNET: ["botnet", "malicious-activity"],
    ThreatCategory.SPAM: ["spam"],
    ThreatCategory.CRYPTOMINING: ["cryptomining", "malicious-activity"],
    ThreatCategory.EXPLOIT_KIT: ["exploit", "malicious-activity"],
    ThreatCategory.SCANNER: ["scanner", "malicious-activity"],
    ThreatCategory.TOR_EXIT: ["tor", "anonymization"],
    ThreatCategory.VPN_PROXY: ["anonymization"],
    ThreatCategory.UNKNOWN: ["malicious-activity"],
}

_MALWARE_TYPE_MAP: Dict[str, str] = {
    "ransomware": "ransomware",
    "backdoor": "backdoor",
    "rat": "remote-access-trojan",
    "trojan": "trojan",
    "botnet": "bot",
    "downloader": "downloader",
    "dropper": "dropper",
    "exploit": "exploit-kit",
    "rootkit": "rootkit",
    "spyware": "spyware",
    "worm": "worm",
    "virus": "virus",
    "apt": "backdoor",
}


def ioc_to_stix_pattern(ioc: IOC) -> Optional[str]:
    """
    Convert an IOC to a STIX 2.1 indicator pattern string.

    Returns None if the IOC type has no STIX mapping.
    """
    template = _TYPE_TO_STIX_PATTERN.get(ioc.ioc_type)
    if not template:
        return None

    # File hashes already have brackets; others need wrapping
    pattern = template.format(value=ioc.value)
    if not pattern.startswith("["):
        pattern = f"[{pattern}]"
    return pattern


def ioc_to_labels(ioc: IOC) -> List[str]:
    """Derive STIX indicator labels from IOC threat categories."""
    labels: List[str] = []
    for cat in ioc.threat_categories:
        labels.extend(_THREAT_CAT_TO_LABELS.get(cat, ["malicious-activity"]))
    labels.extend(ioc.tags)
    # Deduplicate while preserving order
    seen = set()
    unique = []
    for lbl in labels:
        if lbl not in seen:
            seen.add(lbl)
            unique.append(lbl)
    return unique or ["malicious-activity"]


# ---------------------------------------------------------------------------
# STIX object builders
# ---------------------------------------------------------------------------

def build_identity(name: str = "ThreatIntel Platform") -> Dict[str, Any]:
    """Build a STIX 2.1 Identity object representing this tool."""
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": _new_stix_id("identity"),
        "created": _now_stix(),
        "modified": _now_stix(),
        "name": name,
        "identity_class": "system",
        "description": (
            "ThreatIntel — Threat Intelligence Aggregator and IOC Enrichment Platform "
            "by Edward Marez. Generates STIX 2.1 bundles from ingested IOC feeds."
        ),
    }


def ioc_to_stix_indicator(ioc: IOC, created_by_ref: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Convert an IOC to a STIX 2.1 Indicator object.

    Returns None if the IOC type cannot be represented as a STIX pattern.
    """
    pattern = ioc_to_stix_pattern(ioc)
    if not pattern:
        return None

    stix_id = ioc.stix_id or _new_stix_id("indicator")
    indicator: Dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": stix_id,
        "created": _dt_to_stix(ioc.first_seen),
        "modified": _dt_to_stix(ioc.last_seen),
        "name": f"{ioc.ioc_type.value.upper()}: {ioc.value}",
        "description": (
            f"Reputation score: {ioc.reputation_score}/100. "
            f"Feeds: {', '.join(ioc.feed_sources)}. "
            f"{ioc.notes}".strip()
        ),
        "indicator_types": ioc_to_labels(ioc)[:3],  # STIX spec allows multiple types
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": _dt_to_stix(ioc.first_seen),
        "confidence": _score_to_stix_confidence(ioc.reputation_score),
        "labels": ioc_to_labels(ioc),
        "lang": "en",
    }

    if ioc.last_seen and ioc.last_seen != ioc.first_seen:
        indicator["valid_until"] = _dt_to_stix(ioc.last_seen)

    if created_by_ref:
        indicator["created_by_ref"] = created_by_ref

    if ioc.campaign:
        indicator["description"] += f" Campaign: {ioc.campaign}."

    if ioc.mitre_techniques:
        indicator["external_references"] = [
            {
                "source_name": "mitre-attack",
                "external_id": tech_id,
                "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}",
            }
            for tech_id in ioc.mitre_techniques
        ]

    return indicator


def build_malware_object(
    name: str,
    malware_type: str = "trojan",
    description: str = "",
    aliases: Optional[List[str]] = None,
    is_family: bool = True,
    created_by_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a STIX 2.1 Malware object."""
    # Normalize malware type to STIX vocabulary
    stix_malware_type = _MALWARE_TYPE_MAP.get(malware_type.lower(), malware_type.lower())

    obj: Dict[str, Any] = {
        "type": "malware",
        "spec_version": "2.1",
        "id": _new_stix_id("malware"),
        "created": _now_stix(),
        "modified": _now_stix(),
        "name": name,
        "description": description,
        "malware_types": [stix_malware_type],
        "is_family": is_family,
    }
    if aliases:
        obj["aliases"] = aliases
    if created_by_ref:
        obj["created_by_ref"] = created_by_ref
    return obj


def build_attack_pattern(
    name: str,
    mitre_id: str,
    description: str = "",
    created_by_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a STIX 2.1 Attack-Pattern object with a MITRE ATT&CK external reference."""
    technique_url = f"https://attack.mitre.org/techniques/{mitre_id.replace('.', '/')}"
    obj: Dict[str, Any] = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": _new_stix_id("attack-pattern"),
        "created": _now_stix(),
        "modified": _now_stix(),
        "name": name,
        "description": description,
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": mitre_id,
                "url": technique_url,
            }
        ],
    }
    if created_by_ref:
        obj["created_by_ref"] = created_by_ref
    return obj


def build_relationship(
    source_ref: str,
    target_ref: str,
    relationship_type: str = "indicates",
    description: str = "",
    created_by_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a STIX 2.1 Relationship object."""
    obj: Dict[str, Any] = {
        "type": "relationship",
        "spec_version": "2.1",
        "id": _new_stix_id("relationship"),
        "created": _now_stix(),
        "modified": _now_stix(),
        "relationship_type": relationship_type,
        "source_ref": source_ref,
        "target_ref": target_ref,
    }
    if description:
        obj["description"] = description
    if created_by_ref:
        obj["created_by_ref"] = created_by_ref
    return obj


def build_observed_data(
    ioc: IOC,
    count: int = 1,
    created_by_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build a STIX 2.1 Observed-Data object with a cyber observable for the IOC.
    """
    observable = _ioc_to_observable(ioc)
    obj: Dict[str, Any] = {
        "type": "observed-data",
        "spec_version": "2.1",
        "id": _new_stix_id("observed-data"),
        "created": _dt_to_stix(ioc.first_seen),
        "modified": _dt_to_stix(ioc.last_seen),
        "first_observed": _dt_to_stix(ioc.first_seen),
        "last_observed": _dt_to_stix(ioc.last_seen),
        "number_observed": count,
        "object_refs": [],
    }
    if observable:
        obj["object_refs"] = [observable["id"]]
        # STIX 2.1 embeds observables via refs — we include the observable separately
    if created_by_ref:
        obj["created_by_ref"] = created_by_ref
    return obj, observable


def _ioc_to_observable(ioc: IOC) -> Optional[Dict[str, Any]]:
    """Build a STIX Cyber Observable for the given IOC type."""
    obs_id = _new_stix_id(_stix_observable_type(ioc.ioc_type))

    if ioc.ioc_type == IOCType.IPV4:
        return {"type": "ipv4-addr", "spec_version": "2.1", "id": obs_id, "value": ioc.value}
    elif ioc.ioc_type == IOCType.IPV6:
        return {"type": "ipv6-addr", "spec_version": "2.1", "id": obs_id, "value": ioc.value}
    elif ioc.ioc_type == IOCType.DOMAIN:
        return {"type": "domain-name", "spec_version": "2.1", "id": obs_id, "value": ioc.value}
    elif ioc.ioc_type == IOCType.URL:
        return {"type": "url", "spec_version": "2.1", "id": obs_id, "value": ioc.value}
    elif ioc.ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
        hash_type_map = {
            IOCType.MD5: "MD5",
            IOCType.SHA1: "SHA-1",
            IOCType.SHA256: "SHA-256",
        }
        return {
            "type": "file",
            "spec_version": "2.1",
            "id": _new_stix_id("file"),
            "hashes": {hash_type_map[ioc.ioc_type]: ioc.value},
        }
    elif ioc.ioc_type == IOCType.EMAIL:
        return {"type": "email-addr", "spec_version": "2.1", "id": obs_id, "value": ioc.value}
    return None


def _stix_observable_type(ioc_type: IOCType) -> str:
    mapping = {
        IOCType.IPV4: "ipv4-addr",
        IOCType.IPV6: "ipv6-addr",
        IOCType.DOMAIN: "domain-name",
        IOCType.URL: "url",
        IOCType.MD5: "file",
        IOCType.SHA1: "file",
        IOCType.SHA256: "file",
        IOCType.EMAIL: "email-addr",
    }
    return mapping.get(ioc_type, "artifact")


def _score_to_stix_confidence(score: int) -> int:
    """Convert ThreatIntel 0-100 score to STIX 0-100 confidence."""
    return max(0, min(100, score))


# ---------------------------------------------------------------------------
# STIXProcessor class
# ---------------------------------------------------------------------------

class STIXProcessor:
    """
    High-level STIX 2.1 bundle processor.

    Usage
    -----
    # Generate a bundle from IOCs
    processor = STIXProcessor()
    bundle = processor.generate_bundle(ioc_list)
    processor.save_bundle(bundle, "output.json")

    # Parse an existing bundle
    iocs = processor.parse_bundle_file("bundle.json")
    """

    def __init__(self, tool_name: str = "ThreatIntel Platform"):
        self.tool_name = tool_name
        self._identity = build_identity(tool_name)

    @property
    def identity_id(self) -> str:
        return self._identity["id"]

    def generate_bundle(
        self,
        iocs: List[IOC],
        include_malware: bool = True,
        include_attack_patterns: bool = True,
        include_observed_data: bool = False,
        bundle_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Generate a STIX 2.1 bundle from a list of IOC objects.

        The bundle contains:
        - Identity object (tool provenance)
        - Indicator objects for each IOC
        - Malware objects for each unique campaign
        - Attack-Pattern objects for each unique MITRE technique
        - Relationship objects (indicator → indicates → malware)
        - Relationship objects (indicator → uses → attack-pattern)

        Parameters
        ----------
        iocs : list of IOC
        include_malware : bool
            Generate Malware objects from campaign names.
        include_attack_patterns : bool
            Generate Attack-Pattern objects from MITRE techniques.
        include_observed_data : bool
            Generate Observed-Data objects (verbose, use for specific use cases).
        bundle_id : str, optional
            Override the auto-generated bundle ID.

        Returns
        -------
        dict
            STIX 2.1 bundle dictionary (JSON-serializable).
        """
        stix_objects: List[Dict[str, Any]] = [self._identity]

        # Index: campaign → malware STIX object
        campaign_malware_map: Dict[str, Dict[str, Any]] = {}
        # Index: technique_id → attack-pattern STIX object
        technique_ap_map: Dict[str, Dict[str, Any]] = {}

        # Pre-build malware objects from unique campaigns
        if include_malware:
            unique_campaigns = set(
                ioc.campaign for ioc in iocs if ioc.campaign
            )
            for campaign in unique_campaigns:
                # Infer malware type from threat categories of IOCs in this campaign
                campaign_iocs = [i for i in iocs if i.campaign == campaign]
                malware_type = _infer_malware_type(campaign_iocs)
                mal_obj = build_malware_object(
                    name=campaign,
                    malware_type=malware_type,
                    description=f"Threat actor campaign: {campaign}",
                    created_by_ref=self.identity_id,
                )
                campaign_malware_map[campaign] = mal_obj
                stix_objects.append(mal_obj)

        # Pre-build attack-pattern objects from unique MITRE techniques
        if include_attack_patterns:
            from .mitre_mapper import MITRE_TECHNIQUE_CATALOG
            unique_techniques: set = set()
            for ioc in iocs:
                unique_techniques.update(ioc.mitre_techniques)

            for tech_id in unique_techniques:
                if not tech_id:
                    continue
                tech_info = MITRE_TECHNIQUE_CATALOG.get(tech_id, {})
                ap_obj = build_attack_pattern(
                    name=tech_info.get("name", tech_id),
                    mitre_id=tech_id,
                    description=tech_info.get("description", ""),
                    created_by_ref=self.identity_id,
                )
                technique_ap_map[tech_id] = ap_obj
                stix_objects.append(ap_obj)

        # Build indicator objects + relationships
        relationships: List[Dict[str, Any]] = []
        observables: List[Dict[str, Any]] = []

        for ioc in iocs:
            indicator = ioc_to_stix_indicator(ioc, created_by_ref=self.identity_id)
            if not indicator:
                continue

            stix_objects.append(indicator)
            indicator_id = indicator["id"]

            # Indicator → indicates → Malware
            if ioc.campaign and ioc.campaign in campaign_malware_map:
                rel = build_relationship(
                    source_ref=indicator_id,
                    target_ref=campaign_malware_map[ioc.campaign]["id"],
                    relationship_type="indicates",
                    description=f"{ioc.value} indicates activity associated with {ioc.campaign}",
                    created_by_ref=self.identity_id,
                )
                relationships.append(rel)

            # Indicator → uses → Attack-Pattern
            for tech_id in ioc.mitre_techniques:
                if tech_id in technique_ap_map:
                    rel = build_relationship(
                        source_ref=indicator_id,
                        target_ref=technique_ap_map[tech_id]["id"],
                        relationship_type="uses",
                        description=f"Indicator uses technique {tech_id}",
                        created_by_ref=self.identity_id,
                    )
                    relationships.append(rel)

            # Optional Observed-Data objects
            if include_observed_data:
                obs_data, observable = build_observed_data(ioc, created_by_ref=self.identity_id)
                if observable:
                    observables.append(observable)
                    stix_objects.append(obs_data)

        stix_objects.extend(relationships)
        if observables:
            stix_objects.extend(observables)

        bundle = {
            "type": "bundle",
            "id": bundle_id or _new_stix_id("bundle"),
            "spec_version": "2.1",
            "objects": stix_objects,
        }
        return bundle

    def parse_bundle_file(self, path: str) -> List[IOC]:
        """
        Parse a STIX 2.1 bundle file and return a list of IOC objects.
        Delegates to ioc_parser.parse_stix for the heavy lifting.
        """
        from .ioc_parser import parse_stix
        result = parse_stix(path, feed_id=Path(path).stem)
        return result.iocs

    def save_bundle(self, bundle: Dict[str, Any], output_path: str, indent: int = 2) -> str:
        """Serialize a STIX bundle to a JSON file."""
        from pathlib import Path as PPath
        PPath(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh, indent=indent, ensure_ascii=False)
        return output_path

    def validate_bundle(self, bundle: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        Perform basic structural validation of a STIX 2.1 bundle.

        Returns (is_valid, list_of_errors).
        """
        errors = []

        if bundle.get("type") != "bundle":
            errors.append("Root object must have type='bundle'")
        if bundle.get("spec_version") != "2.1":
            errors.append(f"Expected spec_version='2.1', got {bundle.get('spec_version')!r}")
        if not isinstance(bundle.get("objects"), list):
            errors.append("Bundle must contain an 'objects' array")
            return False, errors

        required_fields = {
            "indicator": ["pattern", "pattern_type", "valid_from"],
            "malware": ["name", "malware_types", "is_family"],
            "attack-pattern": ["name"],
            "relationship": ["relationship_type", "source_ref", "target_ref"],
            "identity": ["name", "identity_class"],
        }

        for i, obj in enumerate(bundle.get("objects", [])):
            obj_type = obj.get("type", "")
            if not obj_type:
                errors.append(f"Object[{i}] missing 'type' field")
                continue
            if "spec_version" not in obj:
                errors.append(f"Object[{i}] ({obj_type}) missing 'spec_version'")
            if "id" not in obj:
                errors.append(f"Object[{i}] ({obj_type}) missing 'id'")
            for req in required_fields.get(obj_type, []):
                if req not in obj:
                    errors.append(f"Object[{i}] ({obj_type}) missing required field '{req}'")

        return len(errors) == 0, errors


def _infer_malware_type(iocs: List[IOC]) -> str:
    """Infer malware type from the threat categories of a list of IOCs."""
    cat_malware_map = {
        ThreatCategory.RANSOMWARE: "ransomware",
        ThreatCategory.MALWARE_C2: "backdoor",
        ThreatCategory.BOTNET: "bot",
        ThreatCategory.EXPLOIT_KIT: "exploit-kit",
        ThreatCategory.CRYPTOMINING: "cryptominer",
        ThreatCategory.PHISHING: "trojan",
        ThreatCategory.APT: "backdoor",
    }
    for ioc in iocs:
        for cat in ioc.threat_categories:
            malware_type = cat_malware_map.get(cat)
            if malware_type:
                return malware_type
    return "trojan"


# Ensure Path is available in module scope for parse_bundle_file
from pathlib import Path
