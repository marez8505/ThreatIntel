"""
reputation_scorer.py — Multi-factor IOC reputation scoring.

Assigns a 0-100 risk score to each IOC based on:
  1. Feed presence: appears in how many feeds (more = higher risk)
  2. Feed confidence: weighted by feed reliability rating (1-5)
  3. IOC age: recently seen = higher score, stale = decay
  4. Context signals: private IP = benign, CDN = benign, new TLD = suspicious
  5. Historical correlation: associated with known campaigns = higher score
  6. Enrichment signals: DGA candidate, Tor exit, suspicious URL path, etc.
  7. MITRE technique count: more mapped techniques = higher risk signal
  8. IOC type base risk: hashes and C2 IPs score higher by default

Score bands:
  0-19   → Benign / Informational
  20-39  → Low Risk
  40-59  → Medium Risk
  60-79  → High Risk
  80-100 → Critical Risk

Author: Edward Marez
License: MIT
"""

import math
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from .ioc_types import IOC, IOCType, ThreatCategory


# ---------------------------------------------------------------------------
# Scoring weights (tunable)
# ---------------------------------------------------------------------------

# Maximum contribution of each factor to the final 0-100 score
WEIGHT_FEED_PRESENCE = 25       # Feed count × per-feed points
WEIGHT_FEED_CONFIDENCE = 20     # Average confidence of feeds, weighted
WEIGHT_AGE = 15                 # Recency of last_seen
WEIGHT_CONTEXT = 20             # Enrichment-derived context signals
WEIGHT_CAMPAIGN = 10            # Known campaign association
WEIGHT_MITRE = 10               # MITRE technique breadth

# Per-IOC-type base risk adjustment (additive to final score before clamping)
TYPE_BASE_RISK: Dict[IOCType, int] = {
    IOCType.IPV4: 5,
    IOCType.IPV6: 5,
    IOCType.DOMAIN: 5,
    IOCType.URL: 8,       # URLs are often direct delivery vectors
    IOCType.MD5: 10,      # File hash = confirmed artifact
    IOCType.SHA1: 10,
    IOCType.SHA256: 10,
    IOCType.EMAIL: 3,
    IOCType.UNKNOWN: 0,
}

# Maximum number of feeds before feed-presence score is capped
MAX_FEEDS_FOR_SCORE = 5

# Age thresholds
FRESH_THRESHOLD_DAYS = 7        # IOC seen in last 7 days = full age score
STALE_THRESHOLD_DAYS = 90       # IOC not seen in 90 days = near-zero age score
DECAY_HALF_LIFE_DAYS = 30       # Exponential decay half-life


class ReputationScorer:
    """
    Computes multi-signal reputation scores for IOC objects.

    Usage
    -----
    scorer = ReputationScorer()
    scorer.score(ioc)              # Modifies ioc.reputation_score in place
    scorer.score_batch(ioc_list)   # Scores a list

    Feed context (confidence ratings, observed dates) is read from
    the IOC's own fields — no external state is required.
    """

    def __init__(
        self,
        feed_confidence_map: Optional[Dict[str, int]] = None,
    ):
        """
        Parameters
        ----------
        feed_confidence_map : dict, optional
            Maps feed_id → confidence rating (1-5).
            Used to weight feed-presence scoring by feed reliability.
            If not provided, all feeds are assumed confidence=3.
        """
        self.feed_confidence_map = feed_confidence_map or {}

    def score(self, ioc: IOC) -> int:
        """
        Compute and assign a reputation score to an IOC.

        Returns the score (0-100) and sets ioc.reputation_score.
        """
        breakdown = self._compute_breakdown(ioc)
        raw = sum(breakdown.values())
        final = max(0, min(100, int(raw)))

        ioc.reputation_score = final
        ioc.enrichment["score_breakdown"] = {k: round(v, 2) for k, v in breakdown.items()}
        return final

    def score_batch(self, iocs: List[IOC]) -> List[int]:
        """Score a list of IOCs. Returns list of scores."""
        return [self.score(ioc) for ioc in iocs]

    def get_score_label(self, score: int) -> str:
        """Return a human-readable risk label for a score."""
        if score < 20:
            return "Benign / Informational"
        elif score < 40:
            return "Low Risk"
        elif score < 60:
            return "Medium Risk"
        elif score < 80:
            return "High Risk"
        else:
            return "Critical Risk"

    def get_score_color(self, score: int) -> str:
        """Return a hex color code for the score band (for reporting)."""
        if score < 20:
            return "#28a745"   # green
        elif score < 40:
            return "#6c757d"   # gray
        elif score < 60:
            return "#ffc107"   # yellow
        elif score < 80:
            return "#fd7e14"   # orange
        else:
            return "#dc3545"   # red

    # ------------------------------------------------------------------
    # Internal scoring factors
    # ------------------------------------------------------------------

    def _compute_breakdown(self, ioc: IOC) -> Dict[str, float]:
        """Return a dict of factor_name → score_contribution."""
        return {
            "base_type": self._score_base_type(ioc),
            "feed_presence": self._score_feed_presence(ioc),
            "feed_confidence": self._score_feed_confidence(ioc),
            "recency": self._score_recency(ioc),
            "context": self._score_context(ioc),
            "campaign": self._score_campaign(ioc),
            "mitre": self._score_mitre(ioc),
        }

    def _score_base_type(self, ioc: IOC) -> float:
        """Base risk from IOC type."""
        return TYPE_BASE_RISK.get(ioc.ioc_type, 0)

    def _score_feed_presence(self, ioc: IOC) -> float:
        """
        Score based on how many distinct feeds the IOC appears in.

        Each feed contributes a diminishing marginal score:
          feed 1: 7 points, feed 2: 5 pts, feed 3: 4 pts, feed 4: 3 pts, 5+: 2 pts
        """
        feed_count = len(set(ioc.feed_sources))
        per_feed_pts = [7, 5, 4, 3, 2]  # diminishing returns
        pts = 0.0
        for i in range(min(feed_count, MAX_FEEDS_FOR_SCORE)):
            pts += per_feed_pts[min(i, len(per_feed_pts) - 1)]
        return min(pts, WEIGHT_FEED_PRESENCE)

    def _score_feed_confidence(self, ioc: IOC) -> float:
        """
        Weighted average feed confidence scaled to WEIGHT_FEED_CONFIDENCE.

        Confidence 1-5 → 0-WEIGHT_FEED_CONFIDENCE proportionally.
        """
        if not ioc.feed_sources:
            return 0.0
        confidences = []
        for feed_id in ioc.feed_sources:
            conf = self.feed_confidence_map.get(feed_id, ioc.confidence)
            confidences.append(max(1, min(5, conf)))
        avg = sum(confidences) / len(confidences)
        # Scale: confidence 3 → ~50%, confidence 5 → 100%
        return round((avg / 5.0) * WEIGHT_FEED_CONFIDENCE, 2)

    def _score_recency(self, ioc: IOC) -> float:
        """
        Exponential decay scoring based on time since last_seen.

        Fresh (≤7d): full score. Stale (>90d): near 0.
        Half-life: 30 days.
        """
        now = datetime.now(timezone.utc)
        last = ioc.last_seen
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        delta_days = max(0.0, (now - last).total_seconds() / 86400)

        if delta_days <= FRESH_THRESHOLD_DAYS:
            return float(WEIGHT_AGE)
        elif delta_days >= STALE_THRESHOLD_DAYS:
            return 0.5  # Retain minimal signal for correlation
        else:
            # Exponential decay from fresh_threshold onward
            decay_days = delta_days - FRESH_THRESHOLD_DAYS
            decayed = WEIGHT_AGE * math.exp(
                -math.log(2) * decay_days / DECAY_HALF_LIFE_DAYS
            )
            return round(max(0.5, decayed), 2)

    def _score_context(self, ioc: IOC) -> float:
        """
        Enrichment-derived context signals.

        Positive signals: DGA candidate, Tor exit, suspicious URL path,
                          high-risk country, suspicious TLD, IP literal in URL.
        Negative signals: CDN/benign domain, private IP, null hash.
        """
        score = 0.0
        tags = set(ioc.tags)
        enrichment = ioc.enrichment

        # --- Negative signals (benign indicators)
        if "known_benign" in tags or "cdn_domain" in tags or "cdn:benign" in tags:
            return -30.0  # Strongly suppress score

        if "private_ip" in tags:
            return -40.0  # Private IPs should never have high reputation scores

        if "null_hash" in tags:
            return -40.0

        # --- Positive signals
        if "tor_exit_node" in tags:
            score += 10

        if "dga_candidate" in tags:
            score += 8

        # Suspicious TLD
        for tag in tags:
            if tag.startswith("suspicious_tld:"):
                score += 5
                break

        # High-risk country
        for tag in tags:
            if tag.startswith("geo:high_risk:"):
                score += 7
                break
            if tag.startswith("geo:medium_risk:"):
                score += 4
                break

        # URL-specific context
        url_analysis = enrichment.get("url_analysis", {})
        if url_analysis.get("malware_extension"):
            score += 6
        if url_analysis.get("has_suspicious_path") or url_analysis.get("advanced_suspicious_path"):
            score += 5
        if url_analysis.get("has_ip_host"):
            score += 4
        if not url_analysis.get("is_https") and ioc.ioc_type == IOCType.URL:
            score += 2

        # Domain DGA score
        domain_analysis = enrichment.get("domain_analysis", {})
        dga_score = domain_analysis.get("dga_score", 0.0)
        score += round(dga_score * 8, 2)

        # Deep subdomain (abuse of trusted domains)
        subdomain_depth = domain_analysis.get("subdomain_depth", 0)
        if subdomain_depth >= 3:
            score += 3

        # Suspicious path keywords
        if "suspicious_path" in tags:
            score += 4

        # Punycode / IDN homograph
        if "punycode" in tags:
            score += 3

        return round(min(score, WEIGHT_CONTEXT), 2)

    def _score_campaign(self, ioc: IOC) -> float:
        """
        Score based on known campaign association.

        IOCs linked to a named campaign score higher.
        Score scales with threat category severity.
        """
        if not ioc.campaign:
            return 0.0

        base = 5.0  # Having any campaign association

        # Boost for severe threat categories
        severity_bonus = {
            ThreatCategory.APT: 5,
            ThreatCategory.RANSOMWARE: 4,
            ThreatCategory.MALWARE_C2: 3,
            ThreatCategory.BOTNET: 2,
            ThreatCategory.EXPLOIT_KIT: 3,
            ThreatCategory.CRYPTOMINING: 1,
            ThreatCategory.PHISHING: 2,
        }
        bonus = 0
        for cat in ioc.threat_categories:
            bonus = max(bonus, severity_bonus.get(cat, 0))

        return min(base + bonus, WEIGHT_CAMPAIGN)

    def _score_mitre(self, ioc: IOC) -> float:
        """
        Score based on the number of MITRE ATT&CK techniques mapped.

        More techniques = higher operational sophistication signal.
        """
        if not ioc.mitre_techniques:
            return 0.0
        # 1 technique → 3 pts, 2 → 5 pts, 3 → 7 pts, 4+ → 9 pts
        count = len(ioc.mitre_techniques)
        pts_table = [0, 3, 5, 7, 9]
        pts = pts_table[min(count, len(pts_table) - 1)]
        return min(pts, WEIGHT_MITRE)

    # ------------------------------------------------------------------
    # Bulk statistics
    # ------------------------------------------------------------------

    def score_statistics(self, iocs: List[IOC]) -> Dict:
        """Compute aggregate scoring statistics for a list of IOCs."""
        if not iocs:
            return {}
        scores = [ioc.reputation_score for ioc in iocs]
        labels = [self.get_score_label(s) for s in scores]

        from collections import Counter
        label_counts = Counter(labels)

        return {
            "count": len(scores),
            "mean": round(sum(scores) / len(scores), 1),
            "min": min(scores),
            "max": max(scores),
            "median": sorted(scores)[len(scores) // 2],
            "high_risk_count": sum(1 for s in scores if s >= 60),
            "critical_count": sum(1 for s in scores if s >= 80),
            "distribution": dict(label_counts),
        }
