"""
mitre_mapper.py — MITRE ATT&CK technique mapping.

Maps IOC characteristics, threat categories, and enrichment data
to relevant MITRE ATT&CK techniques (Enterprise matrix).

References:
  - MITRE ATT&CK Enterprise: https://attack.mitre.org/matrices/enterprise/
  - ATT&CK STIX data: https://github.com/mitre/cti

Author: Edward Marez
License: MIT
"""

from typing import Dict, List, Optional, Set

from .ioc_types import IOC, IOCType, ThreatCategory


# ---------------------------------------------------------------------------
# MITRE ATT&CK Technique Catalog (subset — commonly observed in malware/APT)
# ---------------------------------------------------------------------------
# Format: technique_id → {name, tactic, description, ioc_types, categories}

MITRE_TECHNIQUE_CATALOG: Dict[str, Dict] = {
    # Reconnaissance
    "T1595": {
        "name": "Active Scanning",
        "tactic": "Reconnaissance",
        "description": "Adversaries scan victim infrastructure to gather information about hosts, ports, and services.",
        "ioc_types": [IOCType.IPV4, IOCType.IPV6],
        "categories": [ThreatCategory.SCANNER],
    },
    "T1596": {
        "name": "Search Open Technical Databases",
        "tactic": "Reconnaissance",
        "description": "Adversaries search public databases for target information.",
        "ioc_types": [],
        "categories": [ThreatCategory.APT],
    },
    # Resource Development
    "T1583": {
        "name": "Acquire Infrastructure",
        "tactic": "Resource Development",
        "description": "Adversaries acquire infrastructure like VPS, domains, or botnet nodes.",
        "ioc_types": [IOCType.IPV4, IOCType.DOMAIN],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.APT],
    },
    "T1583.001": {
        "name": "Acquire Infrastructure: Domains",
        "tactic": "Resource Development",
        "description": "Adversaries register domains for use in phishing or C2.",
        "ioc_types": [IOCType.DOMAIN],
        "categories": [ThreatCategory.PHISHING, ThreatCategory.MALWARE_C2],
    },
    "T1583.004": {
        "name": "Acquire Infrastructure: Server",
        "tactic": "Resource Development",
        "description": "Adversaries rent or acquire server infrastructure for operations.",
        "ioc_types": [IOCType.IPV4],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.APT],
    },
    "T1584": {
        "name": "Compromise Infrastructure",
        "tactic": "Resource Development",
        "description": "Adversaries compromise third-party infrastructure to host C2 or stage tools.",
        "ioc_types": [IOCType.IPV4, IOCType.DOMAIN],
        "categories": [ThreatCategory.MALWARE_C2],
    },
    # Initial Access
    "T1566": {
        "name": "Phishing",
        "tactic": "Initial Access",
        "description": "Adversaries send phishing messages to gain initial access.",
        "ioc_types": [IOCType.EMAIL, IOCType.URL, IOCType.DOMAIN],
        "categories": [ThreatCategory.PHISHING],
    },
    "T1566.001": {
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Adversaries send spearphishing emails with malicious attachments.",
        "ioc_types": [IOCType.EMAIL, IOCType.MD5, IOCType.SHA256],
        "categories": [ThreatCategory.PHISHING, ThreatCategory.APT],
    },
    "T1566.002": {
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversaries send spearphishing emails containing links to malicious content.",
        "ioc_types": [IOCType.EMAIL, IOCType.URL],
        "categories": [ThreatCategory.PHISHING],
    },
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "Adversaries exploit vulnerabilities in Internet-facing applications.",
        "ioc_types": [IOCType.IPV4, IOCType.URL],
        "categories": [ThreatCategory.EXPLOIT_KIT],
    },
    # Execution
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries abuse command-line interfaces and scripting to execute commands.",
        "ioc_types": [IOCType.MD5, IOCType.SHA256],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.APT],
    },
    "T1204": {
        "name": "User Execution",
        "tactic": "Execution",
        "description": "Adversaries rely on user execution of a malicious file or link.",
        "ioc_types": [IOCType.URL, IOCType.MD5, IOCType.SHA256],
        "categories": [ThreatCategory.PHISHING],
    },
    # Persistence
    "T1547": {
        "name": "Boot or Logon Autostart Execution",
        "tactic": "Persistence",
        "description": "Adversaries configure system settings to execute malware on startup.",
        "ioc_types": [IOCType.MD5, IOCType.SHA256],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.RANSOMWARE],
    },
    # Defense Evasion
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "description": "Adversaries obfuscate content of an executed payload.",
        "ioc_types": [IOCType.MD5, IOCType.SHA256, IOCType.URL],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.APT],
    },
    "T1036": {
        "name": "Masquerading",
        "tactic": "Defense Evasion",
        "description": "Adversaries manipulate features of artifacts to make them appear legitimate.",
        "ioc_types": [IOCType.DOMAIN, IOCType.URL],
        "categories": [ThreatCategory.PHISHING, ThreatCategory.MALWARE_C2],
    },
    # Command and Control
    "T1071": {
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries communicate using application layer protocols to avoid detection.",
        "ioc_types": [IOCType.DOMAIN, IOCType.IPV4, IOCType.URL],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.BOTNET],
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": "Adversaries use HTTP/HTTPS for C2 communications.",
        "ioc_types": [IOCType.URL, IOCType.DOMAIN, IOCType.IPV4],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.BOTNET],
    },
    "T1071.004": {
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "description": "Adversaries use DNS queries as a C2 channel.",
        "ioc_types": [IOCType.DOMAIN],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.APT],
    },
    "T1090": {
        "name": "Proxy",
        "tactic": "Command and Control",
        "description": "Adversaries use proxies or anonymization infrastructure for C2.",
        "ioc_types": [IOCType.IPV4, IOCType.DOMAIN],
        "categories": [ThreatCategory.TOR_EXIT, ThreatCategory.VPN_PROXY],
    },
    "T1090.003": {
        "name": "Proxy: Multi-hop Proxy",
        "tactic": "Command and Control",
        "description": "Adversaries chain multiple proxies to make attribution harder.",
        "ioc_types": [IOCType.IPV4],
        "categories": [ThreatCategory.TOR_EXIT, ThreatCategory.VPN_PROXY],
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversaries transfer malicious tools from external systems.",
        "ioc_types": [IOCType.URL, IOCType.DOMAIN, IOCType.IPV4],
        "categories": [ThreatCategory.MALWARE_C2],
    },
    "T1571": {
        "name": "Non-Standard Port",
        "tactic": "Command and Control",
        "description": "Adversaries communicate over non-standard ports to evade detection.",
        "ioc_types": [IOCType.IPV4, IOCType.URL],
        "categories": [ThreatCategory.MALWARE_C2],
    },
    "T1573": {
        "name": "Encrypted Channel",
        "tactic": "Command and Control",
        "description": "Adversaries employ encryption for C2 communications.",
        "ioc_types": [IOCType.DOMAIN, IOCType.URL],
        "categories": [ThreatCategory.MALWARE_C2, ThreatCategory.APT],
    },
    # Exfiltration
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Adversaries steal data over an established C2 channel.",
        "ioc_types": [IOCType.DOMAIN, IOCType.IPV4, IOCType.URL],
        "categories": [ThreatCategory.APT, ThreatCategory.MALWARE_C2],
    },
    "T1567": {
        "name": "Exfiltration Over Web Service",
        "tactic": "Exfiltration",
        "description": "Adversaries use Web services to exfiltrate data.",
        "ioc_types": [IOCType.URL, IOCType.DOMAIN],
        "categories": [ThreatCategory.APT],
    },
    # Impact
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "description": "Adversaries encrypt data on target systems to disrupt access.",
        "ioc_types": [IOCType.MD5, IOCType.SHA256, IOCType.DOMAIN, IOCType.IPV4],
        "categories": [ThreatCategory.RANSOMWARE],
    },
    "T1496": {
        "name": "Resource Hijacking",
        "tactic": "Impact",
        "description": "Adversaries leverage victim resources for cryptomining.",
        "ioc_types": [IOCType.DOMAIN, IOCType.IPV4, IOCType.URL],
        "categories": [ThreatCategory.CRYPTOMINING],
    },
    "T1498": {
        "name": "Network Denial of Service",
        "tactic": "Impact",
        "description": "Adversaries perform DoS attacks to disrupt availability.",
        "ioc_types": [IOCType.IPV4, IOCType.DOMAIN],
        "categories": [ThreatCategory.BOTNET],
    },
    # Discovery
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries scan for open ports and services on the network.",
        "ioc_types": [IOCType.IPV4],
        "categories": [ThreatCategory.SCANNER],
    },
    # Credential Access
    "T1539": {
        "name": "Steal Web Session Cookie",
        "tactic": "Credential Access",
        "description": "Adversaries steal session cookies to bypass authentication.",
        "ioc_types": [IOCType.URL, IOCType.DOMAIN],
        "categories": [ThreatCategory.PHISHING],
    },
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries use brute force techniques to gain access to accounts.",
        "ioc_types": [IOCType.IPV4],
        "categories": [ThreatCategory.SCANNER, ThreatCategory.BOTNET],
    },
    # Collection
    "T1560": {
        "name": "Archive Collected Data",
        "tactic": "Collection",
        "description": "Adversaries may archive data before exfiltration.",
        "ioc_types": [IOCType.MD5, IOCType.SHA256],
        "categories": [ThreatCategory.APT],
    },
}

# Tactic ordering for display
TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


# ---------------------------------------------------------------------------
# MitreMapper class
# ---------------------------------------------------------------------------

class MitreMapper:
    """
    Maps IOC characteristics to relevant MITRE ATT&CK techniques.

    Mapping is based on:
    1. IOC type (IP → C2/scanning techniques, URL → phishing/download, etc.)
    2. Threat categories assigned to the IOC
    3. Enrichment context (Tor exit → T1090.003, DGA domain → T1568, etc.)
    4. Explicit technique IDs already assigned to the IOC

    Usage
    -----
    mapper = MitreMapper()
    techniques = mapper.map_ioc(ioc)
    ioc.mitre_techniques = [t["id"] for t in techniques]
    """

    def __init__(self, max_techniques: int = 5):
        """
        Parameters
        ----------
        max_techniques : int
            Maximum number of ATT&CK techniques to assign per IOC.
        """
        self.max_techniques = max_techniques

    def map_ioc(self, ioc: IOC) -> List[Dict]:
        """
        Map a single IOC to relevant MITRE ATT&CK techniques.

        Returns a list of dicts: [{id, name, tactic, description}, ...]
        sorted by relevance (most specific first).
        """
        scored: Dict[str, int] = {}  # technique_id → relevance score

        for tech_id, tech in MITRE_TECHNIQUE_CATALOG.items():
            score = 0

            # IOC type match
            if ioc.ioc_type in tech["ioc_types"]:
                # Sub-techniques (e.g., T1071.001) score higher than parents
                if "." in tech_id:
                    score += 3
                else:
                    score += 2

            # Threat category match
            for cat in ioc.threat_categories:
                if cat in tech["categories"]:
                    score += 2

            # Enrichment-derived signals
            enrichment = ioc.enrichment
            tags = set(ioc.tags)

            if "tor_exit_node" in tags:
                if tech_id in ("T1090", "T1090.003"):
                    score += 4

            if "dga_candidate" in tags:
                if tech_id in ("T1071.004", "T1568"):
                    score += 3

            if "cdn_domain" in tags or "known_benign" in tags:
                score -= 5

            url_analysis = enrichment.get("url_analysis", {})
            if url_analysis.get("has_suspicious_path"):
                if tech_id in ("T1105", "T1071.001"):
                    score += 2

            if not url_analysis.get("is_https", True) and ioc.ioc_type == IOCType.URL:
                if tech_id == "T1071.001":
                    score += 1

            if score > 0:
                scored[tech_id] = score

        # Sort by score descending, then technique ID for determinism
        ranked = sorted(scored.items(), key=lambda x: (-x[1], x[0]))
        top = ranked[: self.max_techniques]

        return [
            {
                "id": tech_id,
                "name": MITRE_TECHNIQUE_CATALOG[tech_id]["name"],
                "tactic": MITRE_TECHNIQUE_CATALOG[tech_id]["tactic"],
                "description": MITRE_TECHNIQUE_CATALOG[tech_id]["description"],
                "relevance_score": score,
                "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}",
            }
            for tech_id, score in top
        ]

    def map_and_assign(self, ioc: IOC) -> IOC:
        """Map techniques and assign them to ioc.mitre_techniques. Returns ioc."""
        techniques = self.map_ioc(ioc)
        ioc.mitre_techniques = list(
            dict.fromkeys(
                list(ioc.mitre_techniques) + [t["id"] for t in techniques]
            )
        )[: self.max_techniques]
        return ioc

    def map_batch(self, iocs: List[IOC], assign: bool = True) -> Dict[str, List[Dict]]:
        """
        Map techniques for a list of IOCs.

        Parameters
        ----------
        iocs : list of IOC
        assign : bool
            If True, assigns techniques to each ioc.mitre_techniques.

        Returns
        -------
        dict mapping ioc.value → list of technique dicts
        """
        results = {}
        for ioc in iocs:
            techniques = self.map_ioc(ioc)
            results[ioc.value] = techniques
            if assign:
                ioc.mitre_techniques = list(
                    dict.fromkeys(
                        list(ioc.mitre_techniques) + [t["id"] for t in techniques]
                    )
                )[: self.max_techniques]
        return results

    def get_technique(self, technique_id: str) -> Optional[Dict]:
        """Look up a technique by its ATT&CK ID."""
        tech = MITRE_TECHNIQUE_CATALOG.get(technique_id)
        if not tech:
            return None
        return {
            "id": technique_id,
            "name": tech["name"],
            "tactic": tech["tactic"],
            "description": tech["description"],
            "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}",
        }

    def techniques_by_tactic(self, tactic: str) -> List[Dict]:
        """Return all catalogued techniques for a given tactic."""
        results = []
        for tech_id, tech in MITRE_TECHNIQUE_CATALOG.items():
            if tech["tactic"].lower() == tactic.lower():
                results.append({"id": tech_id, **tech})
        return results

    def summarize_campaign_techniques(self, iocs: List[IOC]) -> Dict[str, int]:
        """
        Summarize ATT&CK technique frequency across a list of IOCs.

        Returns a dict of technique_id → occurrence_count, sorted descending.
        """
        counts: Dict[str, int] = {}
        for ioc in iocs:
            for tech_id in ioc.mitre_techniques:
                counts[tech_id] = counts.get(tech_id, 0) + 1
        return dict(sorted(counts.items(), key=lambda x: -x[1]))
