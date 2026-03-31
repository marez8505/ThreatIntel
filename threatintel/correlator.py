"""
correlator.py — Cross-feed IOC correlation engine.

Identifies overlapping IOCs across multiple threat intelligence feeds,
clusters related indicators by campaign/infrastructure, and computes
correlation scores to prioritize analyst review.

Correlation methods:
  1. Exact value match across feeds (primary deduplication)
  2. Campaign/actor attribution clustering
  3. Network proximity (IPs in same /24 subnet)
  4. Domain-to-IP infrastructure correlation (shared hostname patterns)
  5. Temporal co-occurrence (IOCs seen in same time window)
  6. MITRE technique overlap (IOCs sharing ATT&CK coverage)

Author: Edward Marez
License: MIT
"""

import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .ioc_types import IOC, IOCType, ThreatCategory


# ---------------------------------------------------------------------------
# Data classes for correlation results
# ---------------------------------------------------------------------------

class CorrelationCluster:
    """
    A group of IOCs that are correlated with each other.

    Attributes
    ----------
    cluster_id : str
        Unique identifier for this cluster.
    method : str
        Correlation method that formed this cluster.
    ioc_values : list of str
        Values of IOCs in this cluster.
    feeds : set of str
        All feed IDs contributing to this cluster.
    campaigns : set of str
        Campaign names represented.
    threat_categories : set of ThreatCategory
        Threat categories represented.
    confidence_score : float
        Cluster confidence (0-1) based on overlap strength.
    mitre_techniques : list of str
        Aggregated ATT&CK techniques across cluster members.
    notes : str
        Human-readable explanation of why these IOCs were correlated.
    """

    def __init__(
        self,
        cluster_id: str,
        method: str,
        iocs: List[IOC],
        notes: str = "",
    ):
        self.cluster_id = cluster_id
        self.method = method
        self.ioc_values = [ioc.value for ioc in iocs]
        self.ioc_types = list({ioc.ioc_type.value for ioc in iocs})
        self.feeds = set(f for ioc in iocs for f in ioc.feed_sources)
        self.campaigns = set(ioc.campaign for ioc in iocs if ioc.campaign)
        self.threat_categories = set(c for ioc in iocs for c in ioc.threat_categories)
        self.mitre_techniques = list(
            dict.fromkeys(tech for ioc in iocs for tech in ioc.mitre_techniques)
        )
        self.avg_reputation_score = (
            sum(ioc.reputation_score for ioc in iocs) / len(iocs) if iocs else 0
        )
        self.notes = notes
        self.ioc_count = len(iocs)
        self.feed_count = len(self.feeds)

        # Confidence: more feeds = higher confidence
        self.confidence_score = round(min(1.0, self.feed_count / 3.0), 3)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "method": self.method,
            "ioc_count": self.ioc_count,
            "ioc_values": self.ioc_values,
            "ioc_types": self.ioc_types,
            "feeds": sorted(self.feeds),
            "feed_count": self.feed_count,
            "campaigns": sorted(self.campaigns),
            "threat_categories": [c.value for c in self.threat_categories],
            "mitre_techniques": self.mitre_techniques,
            "avg_reputation_score": round(self.avg_reputation_score, 1),
            "confidence_score": self.confidence_score,
            "notes": self.notes,
        }


class CorrelationReport:
    """Container for all correlation results."""

    def __init__(
        self,
        clusters: List[CorrelationCluster],
        overlapping_iocs: List[str],
        feed_overlap_matrix: Dict[str, Dict[str, int]],
        summary: Dict[str, Any],
    ):
        self.clusters = clusters
        self.overlapping_iocs = overlapping_iocs
        self.feed_overlap_matrix = feed_overlap_matrix
        self.summary = summary
        self.generated_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "summary": self.summary,
            "clusters": [c.to_dict() for c in self.clusters],
            "overlapping_iocs": self.overlapping_iocs,
            "feed_overlap_matrix": self.feed_overlap_matrix,
        }

    def save(self, output_path: str, indent: int = 2) -> str:
        """Save the correlation report to a JSON file."""
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=indent, ensure_ascii=False)
        return output_path


# ---------------------------------------------------------------------------
# Correlator class
# ---------------------------------------------------------------------------

class Correlator:
    """
    Cross-feed IOC correlation engine.

    Usage
    -----
    correlator = Correlator()
    report = correlator.correlate(all_iocs)
    report.save("correlations.json")
    """

    def __init__(
        self,
        subnet_correlation: bool = True,
        temporal_window_days: int = 30,
        min_cluster_size: int = 2,
    ):
        """
        Parameters
        ----------
        subnet_correlation : bool
            Enable /24 subnet proximity correlation for IP IOCs.
        temporal_window_days : int
            Time window (days) for temporal co-occurrence correlation.
        min_cluster_size : int
            Minimum IOCs to form a cluster (default 2).
        """
        self.subnet_correlation = subnet_correlation
        self.temporal_window_days = temporal_window_days
        self.min_cluster_size = min_cluster_size

    def correlate(self, iocs: List[IOC]) -> CorrelationReport:
        """
        Run all correlation methods on a list of IOCs.

        Returns a CorrelationReport.
        """
        clusters: List[CorrelationCluster] = []
        cluster_counter = [0]  # mutable counter

        def next_id(method: str) -> str:
            cluster_counter[0] += 1
            return f"{method.upper()[:4]}-{cluster_counter[0]:04d}"

        # 1. Cross-feed exact value overlap
        cross_feed_clusters = self._correlate_cross_feed(iocs, next_id)
        clusters.extend(cross_feed_clusters)

        # 2. Campaign clustering
        campaign_clusters = self._correlate_campaign(iocs, next_id)
        clusters.extend(campaign_clusters)

        # 3. Subnet proximity (/24)
        if self.subnet_correlation:
            subnet_clusters = self._correlate_subnet(iocs, next_id)
            clusters.extend(subnet_clusters)

        # 4. Domain infrastructure similarity
        domain_clusters = self._correlate_domain_pattern(iocs, next_id)
        clusters.extend(domain_clusters)

        # 5. Temporal co-occurrence
        temporal_clusters = self._correlate_temporal(iocs, next_id)
        clusters.extend(temporal_clusters)

        # 6. MITRE technique overlap
        mitre_clusters = self._correlate_mitre(iocs, next_id)
        clusters.extend(mitre_clusters)

        # Filter clusters below minimum size
        clusters = [c for c in clusters if c.ioc_count >= self.min_cluster_size]

        # Deduplicate single-IOC clusters
        clusters = _deduplicate_clusters(clusters)

        # Compute feed overlap matrix
        overlap_matrix = self._build_feed_overlap_matrix(iocs)

        # Identify overlapping IOCs (appear in 2+ feeds)
        overlapping = [
            ioc.value for ioc in iocs if len(set(ioc.feed_sources)) >= 2
        ]

        summary = {
            "total_iocs": len(iocs),
            "total_clusters": len(clusters),
            "overlapping_ioc_count": len(overlapping),
            "feeds_represented": len({f for ioc in iocs for f in ioc.feed_sources}),
            "campaigns_represented": len({ioc.campaign for ioc in iocs if ioc.campaign}),
            "correlation_methods": [
                "cross_feed_exact",
                "campaign_attribution",
                "subnet_proximity",
                "domain_pattern",
                "temporal_cooccurrence",
                "mitre_technique",
            ],
        }

        return CorrelationReport(
            clusters=sorted(clusters, key=lambda c: -c.avg_reputation_score),
            overlapping_iocs=overlapping,
            feed_overlap_matrix=overlap_matrix,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # Correlation methods
    # ------------------------------------------------------------------

    def _correlate_cross_feed(
        self, iocs: List[IOC], next_id
    ) -> List[CorrelationCluster]:
        """
        Find IOCs that appear in 2+ feeds (exact value match).
        These are the highest-confidence malicious indicators.
        """
        clusters = []
        # Group by normalized value
        by_value: Dict[str, List[IOC]] = defaultdict(list)
        for ioc in iocs:
            by_value[ioc.value.lower()].append(ioc)

        for value, group in by_value.items():
            feeds_in_group = set(f for ioc in group for f in ioc.feed_sources)
            if len(feeds_in_group) >= 2:
                # Merge into a single representative IOC (use highest-scored)
                rep = max(group, key=lambda i: i.reputation_score)
                # Create a synthetic merged IOC list
                clusters.append(
                    CorrelationCluster(
                        cluster_id=next_id("cross"),
                        method="cross_feed_exact",
                        iocs=group,
                        notes=(
                            f"IOC '{value}' observed in {len(feeds_in_group)} feeds: "
                            f"{', '.join(sorted(feeds_in_group))}. "
                            f"High-confidence indicator — multi-feed corroboration."
                        ),
                    )
                )
        return clusters

    def _correlate_campaign(
        self, iocs: List[IOC], next_id
    ) -> List[CorrelationCluster]:
        """
        Cluster IOCs by shared campaign attribution.
        """
        clusters = []
        by_campaign: Dict[str, List[IOC]] = defaultdict(list)
        for ioc in iocs:
            if ioc.campaign:
                by_campaign[ioc.campaign].append(ioc)

        for campaign, group in by_campaign.items():
            if len(group) < self.min_cluster_size:
                continue
            feeds = set(f for ioc in group for f in ioc.feed_sources)
            clusters.append(
                CorrelationCluster(
                    cluster_id=next_id("camp"),
                    method="campaign_attribution",
                    iocs=group,
                    notes=(
                        f"Campaign '{campaign}': {len(group)} IOCs across "
                        f"{len(feeds)} feed(s). All indicators attributed to this actor/campaign."
                    ),
                )
            )
        return clusters

    def _correlate_subnet(
        self, iocs: List[IOC], next_id
    ) -> List[CorrelationCluster]:
        """
        Cluster IPv4 IOCs that share the same /24 subnet.
        Adjacent IPs often represent the same hosting infrastructure.
        """
        clusters = []
        ip_iocs = [ioc for ioc in iocs if ioc.ioc_type == IOCType.IPV4]

        by_subnet: Dict[str, List[IOC]] = defaultdict(list)
        for ioc in ip_iocs:
            parts = ioc.value.split(".")
            if len(parts) == 4:
                subnet = ".".join(parts[:3]) + ".0/24"
                by_subnet[subnet].append(ioc)

        for subnet, group in by_subnet.items():
            if len(group) < self.min_cluster_size:
                continue
            # Only cluster if from different feeds (adds value) OR multiple IPs in same feed
            feeds = set(f for ioc in group for f in ioc.feed_sources)
            if len(group) >= 3 or len(feeds) >= 2:
                clusters.append(
                    CorrelationCluster(
                        cluster_id=next_id("subn"),
                        method="subnet_proximity",
                        iocs=group,
                        notes=(
                            f"Subnet {subnet}: {len(group)} IPs share this /24 block. "
                            f"Suggests shared hosting infrastructure or address block assignment."
                        ),
                    )
                )
        return clusters

    def _correlate_domain_pattern(
        self, iocs: List[IOC], next_id
    ) -> List[CorrelationCluster]:
        """
        Cluster domains sharing structural patterns:
        - Same registered domain (different subdomains)
        - Similar DGA-style naming patterns (length + TLD)
        """
        clusters = []
        domain_iocs = [ioc for ioc in iocs if ioc.ioc_type == IOCType.DOMAIN]

        # Group by registered domain (last two labels)
        by_regdomain: Dict[str, List[IOC]] = defaultdict(list)
        for ioc in domain_iocs:
            parts = ioc.value.rstrip(".").split(".")
            if len(parts) >= 2:
                reg_domain = ".".join(parts[-2:])
                by_regdomain[reg_domain].append(ioc)

        for reg_domain, group in by_regdomain.items():
            if len(group) < self.min_cluster_size:
                continue
            clusters.append(
                CorrelationCluster(
                    cluster_id=next_id("dom"),
                    method="domain_pattern",
                    iocs=group,
                    notes=(
                        f"Domain pattern: {len(group)} subdomains share registered domain "
                        f"'{reg_domain}'. Likely same threat actor infrastructure."
                    ),
                )
            )

        return clusters

    def _correlate_temporal(
        self, iocs: List[IOC], next_id
    ) -> List[CorrelationCluster]:
        """
        Cluster IOCs observed within the same time window.

        IOCs first seen within temporal_window_days of each other
        and sharing threat categories are considered co-occurring.
        """
        clusters = []
        now = datetime.now(timezone.utc)

        # Sort IOCs by first_seen
        sorted_iocs = sorted(
            iocs,
            key=lambda i: i.first_seen.replace(tzinfo=timezone.utc)
            if i.first_seen.tzinfo is None else i.first_seen,
        )

        # Simple sliding window: group IOCs with overlapping active periods
        # and shared threat categories
        processed: Set[str] = set()

        for i, anchor in enumerate(sorted_iocs):
            if anchor.value in processed:
                continue
            anchor_time = anchor.first_seen
            if anchor_time.tzinfo is None:
                anchor_time = anchor_time.replace(tzinfo=timezone.utc)

            window_end = anchor_time + __import__("datetime").timedelta(
                days=self.temporal_window_days
            )
            co_occurring = [anchor]
            anchor_cats = set(anchor.threat_categories)

            for other in sorted_iocs[i + 1:]:
                other_time = other.first_seen
                if other_time.tzinfo is None:
                    other_time = other_time.replace(tzinfo=timezone.utc)

                if other_time > window_end:
                    break
                # Must share at least one threat category and be from a different feed
                if (
                    anchor_cats & set(other.threat_categories)
                    and set(anchor.feed_sources) != set(other.feed_sources)
                    and other.value not in processed
                ):
                    co_occurring.append(other)

            if len(co_occurring) >= self.min_cluster_size:
                for ioc in co_occurring:
                    processed.add(ioc.value)
                clusters.append(
                    CorrelationCluster(
                        cluster_id=next_id("temp"),
                        method="temporal_cooccurrence",
                        iocs=co_occurring,
                        notes=(
                            f"Temporal cluster: {len(co_occurring)} IOCs observed within "
                            f"{self.temporal_window_days}-day window with overlapping "
                            f"threat categories. Possible coordinated campaign activity."
                        ),
                    )
                )

        return clusters

    def _correlate_mitre(
        self, iocs: List[IOC], next_id
    ) -> List[CorrelationCluster]:
        """
        Cluster IOCs sharing 2+ MITRE ATT&CK techniques.

        High technique overlap suggests same TTP profile (same actor or toolkit).
        """
        clusters = []

        # Build IOC → technique set mapping
        ioc_tech_sets: Dict[str, Set[str]] = {}
        for ioc in iocs:
            if ioc.mitre_techniques:
                ioc_tech_sets[ioc.value] = set(ioc.mitre_techniques)

        # Find pairs with significant Jaccard similarity
        values = list(ioc_tech_sets.keys())
        grouped: Dict[frozenset, List[str]] = defaultdict(list)

        for i, v1 in enumerate(values):
            for v2 in values[i + 1:]:
                shared = ioc_tech_sets[v1] & ioc_tech_sets[v2]
                if len(shared) >= 2:
                    key = frozenset(shared)
                    if v1 not in grouped[key]:
                        grouped[key].append(v1)
                    if v2 not in grouped[key]:
                        grouped[key].append(v2)

        for shared_techs, ioc_values in grouped.items():
            if len(ioc_values) < self.min_cluster_size:
                continue
            group = [ioc for ioc in iocs if ioc.value in ioc_values]
            if len(group) < self.min_cluster_size:
                continue
            clusters.append(
                CorrelationCluster(
                    cluster_id=next_id("mitr"),
                    method="mitre_technique",
                    iocs=group,
                    notes=(
                        f"ATT&CK overlap: {len(group)} IOCs share techniques "
                        f"{', '.join(sorted(shared_techs))}. "
                        f"Common TTP profile suggests same actor or toolset."
                    ),
                )
            )
        return clusters

    # ------------------------------------------------------------------
    # Feed overlap matrix
    # ------------------------------------------------------------------

    def _build_feed_overlap_matrix(
        self, iocs: List[IOC]
    ) -> Dict[str, Dict[str, int]]:
        """
        Build a symmetric matrix of IOC overlap counts between feeds.

        matrix[feed_A][feed_B] = count of IOC values shared between feeds A and B.
        """
        # Group IOC values by feed
        feed_ioc_sets: Dict[str, Set[str]] = defaultdict(set)
        for ioc in iocs:
            for feed_id in ioc.feed_sources:
                feed_ioc_sets[feed_id].add(ioc.value.lower())

        feeds = sorted(feed_ioc_sets.keys())
        matrix: Dict[str, Dict[str, int]] = {}

        for feed_a in feeds:
            matrix[feed_a] = {}
            for feed_b in feeds:
                if feed_a == feed_b:
                    matrix[feed_a][feed_b] = len(feed_ioc_sets[feed_a])
                else:
                    shared = feed_ioc_sets[feed_a] & feed_ioc_sets[feed_b]
                    matrix[feed_a][feed_b] = len(shared)

        return matrix


# ---------------------------------------------------------------------------
# Deduplication utility
# ---------------------------------------------------------------------------

def _deduplicate_clusters(clusters: List[CorrelationCluster]) -> List[CorrelationCluster]:
    """
    Remove clusters where all IOC values are already covered by
    a higher-confidence cluster of the same method.
    """
    # Use a simple set-based approach: keep clusters with unique IOC value sets
    seen_sets: List[Set[str]] = []
    unique: List[CorrelationCluster] = []

    for cluster in clusters:
        value_set = set(cluster.ioc_values)
        # Check if this is a subset of an existing cluster
        is_subset = any(value_set <= existing for existing in seen_sets)
        if not is_subset:
            unique.append(cluster)
            seen_sets.append(value_set)

    return unique
