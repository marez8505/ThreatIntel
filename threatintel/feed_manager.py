"""
feed_manager.py — IOC feed management, deduplication, and TTL lifecycle.

Manages multiple IOC feeds with:
  - Multi-format ingestion via ioc_parser
  - Cross-feed deduplication (same IOC value merged, feed sources tracked)
  - TTL-based expiry (configurable per-feed or global)
  - First-seen / last-seen tracking across ingestion runs
  - Feed confidence ratings (1-5) stored per feed
  - Feed statistics and inventory

Author: Edward Marez
License: MIT
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .ioc_types import IOC, IOCStatus, IOCType
from .ioc_parser import parse_feed, ParsedFeedResult


# ---------------------------------------------------------------------------
# Feed metadata dataclass
# ---------------------------------------------------------------------------

class FeedMetadata:
    """Metadata record for a registered IOC feed."""

    def __init__(
        self,
        feed_id: str,
        source_path: str,
        fmt: str,
        confidence: int = 3,
        ttl_days: int = 90,
        description: str = "",
        campaign: Optional[str] = None,
    ):
        self.feed_id = feed_id
        self.source_path = source_path
        self.fmt = fmt
        self.confidence = max(1, min(5, confidence))
        self.ttl_days = ttl_days
        self.description = description
        self.campaign = campaign
        self.ingested_at: Optional[datetime] = None
        self.ioc_count: int = 0
        self.parse_errors: List[str] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feed_id": self.feed_id,
            "source_path": self.source_path,
            "fmt": self.fmt,
            "confidence": self.confidence,
            "ttl_days": self.ttl_days,
            "description": self.description,
            "campaign": self.campaign,
            "ingested_at": self.ingested_at.isoformat() if self.ingested_at else None,
            "ioc_count": self.ioc_count,
            "parse_errors": self.parse_errors,
        }


# ---------------------------------------------------------------------------
# FeedManager class
# ---------------------------------------------------------------------------

class FeedManager:
    """
    Central manager for IOC feeds.

    Maintains a deduplicated in-memory IOC store across all ingested feeds.

    Usage
    -----
    mgr = FeedManager(default_ttl_days=90)

    # Ingest a feed
    mgr.ingest("feeds/sample_feed_1.csv", feed_id="feed1", confidence=4)
    mgr.ingest("feeds/sample_feed_2.json", feed_id="feed2", confidence=3)

    # Get all active IOCs
    iocs = mgr.get_active_iocs()

    # Expire stale IOCs
    expired_count = mgr.expire_stale()

    # Export
    mgr.export_json("all_iocs.json")
    """

    def __init__(self, default_ttl_days: int = 90):
        self.default_ttl_days = default_ttl_days
        self._ioc_store: Dict[str, IOC] = {}     # Normalized value → IOC
        self._feed_registry: Dict[str, FeedMetadata] = {}
        self._ingestion_log: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def ioc_count(self) -> int:
        return len(self._ioc_store)

    @property
    def active_count(self) -> int:
        return sum(1 for ioc in self._ioc_store.values() if ioc.status == IOCStatus.ACTIVE)

    @property
    def feed_count(self) -> int:
        return len(self._feed_registry)

    # ------------------------------------------------------------------
    # Ingestion
    # ------------------------------------------------------------------

    def ingest(
        self,
        source_path: str,
        feed_id: Optional[str] = None,
        fmt: Optional[str] = None,
        confidence: int = 3,
        ttl_days: Optional[int] = None,
        campaign: Optional[str] = None,
        description: str = "",
    ) -> ParsedFeedResult:
        """
        Parse and ingest an IOC feed file.

        Parameters
        ----------
        source_path : str
            Path to the feed file.
        feed_id : str, optional
            Unique identifier for this feed. Defaults to filename stem.
        fmt : str, optional
            Force format: 'csv', 'json', 'stix', 'text', 'openioc'.
        confidence : int
            Feed reliability rating 1-5.
        ttl_days : int, optional
            TTL in days for IOCs from this feed. Defaults to global TTL.
        campaign : str, optional
            Campaign name for IOCs lacking an explicit campaign.
        description : str
            Human-readable feed description.

        Returns
        -------
        ParsedFeedResult
            The raw parse result (for inspection).
        """
        p = Path(source_path)
        feed_id = feed_id or p.stem

        meta = FeedMetadata(
            feed_id=feed_id,
            source_path=str(source_path),
            fmt=fmt or "auto",
            confidence=confidence,
            ttl_days=ttl_days or self.default_ttl_days,
            description=description,
            campaign=campaign,
        )

        try:
            result = parse_feed(
                path=source_path,
                feed_id=feed_id,
                fmt=fmt,
                confidence=confidence,
                campaign=campaign,
            )
        except Exception as exc:
            meta.parse_errors.append(str(exc))
            self._feed_registry[feed_id] = meta
            raise

        meta.ingested_at = datetime.now(timezone.utc)
        meta.ioc_count = len(result.iocs)
        meta.fmt = result.metadata.get("format", fmt or "auto")
        self._feed_registry[feed_id] = meta

        # Merge into dedup store
        new_count = 0
        updated_count = 0

        for ioc in result.iocs:
            key = _ioc_key(ioc)
            existing = self._ioc_store.get(key)

            if existing is None:
                # New IOC
                ioc.confidence = max(ioc.confidence, confidence)
                self._ioc_store[key] = ioc
                new_count += 1
            else:
                # Merge into existing record
                self._merge_ioc(existing, ioc, feed_id, confidence)
                updated_count += 1

        self._ingestion_log.append({
            "feed_id": feed_id,
            "timestamp": meta.ingested_at.isoformat(),
            "ioc_count": meta.ioc_count,
            "new_iocs": new_count,
            "updated_iocs": updated_count,
            "format": meta.fmt,
        })

        return result

    def ingest_directory(
        self,
        directory: str,
        confidence: int = 3,
        ttl_days: Optional[int] = None,
        extensions: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Ingest all feed files in a directory.

        Parameters
        ----------
        directory : str
            Directory path to scan.
        confidence : int
            Default confidence for all feeds.
        ttl_days : int, optional
            Default TTL for all feeds.
        extensions : list of str, optional
            File extensions to include. Default: ['.csv', '.json', '.txt', '.ioc', '.xml']

        Returns
        -------
        dict
            Summary of ingestion results per file.
        """
        if extensions is None:
            extensions = [".csv", ".json", ".txt", ".ioc", ".xml"]

        d = Path(directory)
        if not d.is_dir():
            raise NotADirectoryError(f"Not a directory: {directory}")

        results = {}
        for fpath in sorted(d.iterdir()):
            if fpath.suffix.lower() not in extensions:
                continue
            if fpath.name.startswith(".") or fpath.name == "README.md":
                continue
            try:
                result = self.ingest(
                    str(fpath),
                    confidence=confidence,
                    ttl_days=ttl_days,
                )
                results[fpath.name] = {
                    "status": "ok",
                    "ioc_count": len(result.iocs),
                    "format": result.metadata.get("format", "unknown"),
                }
            except Exception as exc:
                results[fpath.name] = {"status": "error", "error": str(exc)}

        return results

    # ------------------------------------------------------------------
    # IOC access and filtering
    # ------------------------------------------------------------------

    def get_all_iocs(self) -> List[IOC]:
        """Return all IOCs (active + expired + whitelisted)."""
        return list(self._ioc_store.values())

    def get_active_iocs(self) -> List[IOC]:
        """Return only active (non-expired) IOCs."""
        return [ioc for ioc in self._ioc_store.values() if ioc.status == IOCStatus.ACTIVE]

    def get_expired_iocs(self) -> List[IOC]:
        """Return only expired IOCs."""
        return [ioc for ioc in self._ioc_store.values() if ioc.status == IOCStatus.EXPIRED]

    def get_iocs_by_type(self, ioc_type: IOCType) -> List[IOC]:
        """Return all IOCs of a specific type."""
        return [ioc for ioc in self._ioc_store.values() if ioc.ioc_type == ioc_type]

    def get_iocs_by_feed(self, feed_id: str) -> List[IOC]:
        """Return all IOCs from a specific feed."""
        return [
            ioc for ioc in self._ioc_store.values()
            if feed_id in ioc.feed_sources
        ]

    def get_ioc(self, value: str) -> Optional[IOC]:
        """Look up a specific IOC by value."""
        # Try direct lookup first (normalized key)
        for key, ioc in self._ioc_store.items():
            if ioc.value.lower() == value.lower():
                return ioc
        return None

    def get_high_risk_iocs(self, min_score: int = 60) -> List[IOC]:
        """Return IOCs with reputation_score >= min_score."""
        return [
            ioc for ioc in self._ioc_store.values()
            if ioc.reputation_score >= min_score
        ]

    # ------------------------------------------------------------------
    # Expiry and TTL management
    # ------------------------------------------------------------------

    def expire_stale(self, reference_time: Optional[datetime] = None) -> int:
        """
        Mark IOCs as expired if they exceed their feed TTL.

        Parameters
        ----------
        reference_time : datetime, optional
            Time to compare against. Defaults to now.

        Returns
        -------
        int
            Number of IOCs marked as expired.
        """
        now = reference_time or datetime.now(timezone.utc)
        expired_count = 0

        for ioc in self._ioc_store.values():
            if ioc.status != IOCStatus.ACTIVE:
                continue

            # Get TTL from the most recent feed source
            ttl_days = self.default_ttl_days
            for feed_id in ioc.feed_sources:
                feed_meta = self._feed_registry.get(feed_id)
                if feed_meta:
                    ttl_days = max(ttl_days, feed_meta.ttl_days)

            last = ioc.last_seen
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)

            if (now - last).days > ttl_days:
                ioc.status = IOCStatus.EXPIRED
                expired_count += 1

        return expired_count

    def whitelist(self, value: str) -> bool:
        """Mark an IOC as whitelisted (suppress from scoring/reporting)."""
        ioc = self.get_ioc(value)
        if ioc:
            ioc.status = IOCStatus.WHITELISTED
            return True
        return False

    def revoke(self, value: str) -> bool:
        """Mark an IOC as revoked (explicitly removed)."""
        ioc = self.get_ioc(value)
        if ioc:
            ioc.status = IOCStatus.REVOKED
            return True
        return False

    # ------------------------------------------------------------------
    # Deduplication logic
    # ------------------------------------------------------------------

    def _merge_ioc(
        self, existing: IOC, incoming: IOC, feed_id: str, feed_confidence: int
    ) -> None:
        """
        Merge an incoming IOC into an existing record.

        Rules:
        - Add new feed source to feed_sources
        - Update last_seen if incoming is newer
        - Take earlier first_seen
        - Merge tags (deduplicate)
        - Take higher confidence
        - Merge threat categories
        - Merge MITRE techniques
        - Keep existing campaign if not overridden
        """
        # Add feed source
        if feed_id not in existing.feed_sources:
            existing.feed_sources.append(feed_id)

        # Update timestamps
        incoming_last = incoming.last_seen
        if incoming_last.tzinfo is None:
            incoming_last = incoming_last.replace(tzinfo=timezone.utc)
        existing_last = existing.last_seen
        if existing_last.tzinfo is None:
            existing_last = existing_last.replace(tzinfo=timezone.utc)
        if incoming_last > existing_last:
            existing.last_seen = incoming_last

        incoming_first = incoming.first_seen
        if incoming_first.tzinfo is None:
            incoming_first = incoming_first.replace(tzinfo=timezone.utc)
        existing_first = existing.first_seen
        if existing_first.tzinfo is None:
            existing_first = existing_first.replace(tzinfo=timezone.utc)
        if incoming_first < existing_first:
            existing.first_seen = incoming_first

        # Merge tags
        existing_tags = set(existing.tags)
        for tag in incoming.tags:
            if tag not in existing_tags:
                existing.tags.append(tag)

        # Take higher confidence
        existing.confidence = max(existing.confidence, feed_confidence, incoming.confidence)

        # Merge threat categories
        for cat in incoming.threat_categories:
            if cat not in existing.threat_categories:
                existing.threat_categories.append(cat)

        # Merge MITRE techniques
        existing_techs = set(existing.mitre_techniques)
        for tech in incoming.mitre_techniques:
            if tech not in existing_techs:
                existing.mitre_techniques.append(tech)

        # Campaign: take first non-None value
        if not existing.campaign and incoming.campaign:
            existing.campaign = incoming.campaign

        # Re-activate if expired
        if existing.status == IOCStatus.EXPIRED:
            existing.status = IOCStatus.ACTIVE

    # ------------------------------------------------------------------
    # Export and statistics
    # ------------------------------------------------------------------

    def export_json(self, output_path: str, active_only: bool = False) -> str:
        """Export all (or only active) IOCs to a JSON file."""
        iocs = self.get_active_iocs() if active_only else self.get_all_iocs()
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(
                {"ioc_count": len(iocs), "iocs": [i.to_dict() for i in iocs]},
                fh,
                indent=2,
                ensure_ascii=False,
            )
        return output_path

    def export_csv(self, output_path: str, active_only: bool = False) -> str:
        """Export IOCs to a CSV file."""
        import csv
        iocs = self.get_active_iocs() if active_only else self.get_all_iocs()
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        fieldnames = [
            "value", "ioc_type", "status", "reputation_score",
            "threat_categories", "feed_sources", "first_seen", "last_seen",
            "tags", "confidence", "campaign", "mitre_techniques",
        ]

        with open(output_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for ioc in iocs:
                d = ioc.to_dict()
                row = {f: d.get(f, "") for f in fieldnames}
                # Serialize lists to semicolon-separated strings
                for f in ("threat_categories", "feed_sources", "tags", "mitre_techniques"):
                    if isinstance(row[f], list):
                        row[f] = ";".join(str(x) for x in row[f])
                writer.writerow(row)
        return output_path

    def statistics(self) -> Dict[str, Any]:
        """Return aggregate statistics about the current IOC store."""
        all_iocs = list(self._ioc_store.values())
        if not all_iocs:
            return {"total": 0}

        type_counts: Dict[str, int] = {}
        status_counts: Dict[str, int] = {}
        score_sum = 0

        for ioc in all_iocs:
            type_counts[ioc.ioc_type.value] = type_counts.get(ioc.ioc_type.value, 0) + 1
            status_counts[ioc.status.value] = status_counts.get(ioc.status.value, 0) + 1
            score_sum += ioc.reputation_score

        multi_feed = sum(1 for ioc in all_iocs if len(set(ioc.feed_sources)) >= 2)

        return {
            "total": len(all_iocs),
            "active": status_counts.get("active", 0),
            "expired": status_counts.get("expired", 0),
            "whitelisted": status_counts.get("whitelisted", 0),
            "by_type": type_counts,
            "by_status": status_counts,
            "avg_reputation_score": round(score_sum / len(all_iocs), 1),
            "multi_feed_iocs": multi_feed,
            "feeds_ingested": len(self._feed_registry),
            "feed_ids": list(self._feed_registry.keys()),
        }

    def get_feed_inventory(self) -> List[Dict[str, Any]]:
        """Return feed registration records."""
        return [meta.to_dict() for meta in self._feed_registry.values()]

    def feed_confidence_map(self) -> Dict[str, int]:
        """Return {feed_id: confidence} map for use with ReputationScorer."""
        return {fid: meta.confidence for fid, meta in self._feed_registry.items()}


# ---------------------------------------------------------------------------
# Key normalization
# ---------------------------------------------------------------------------

def _ioc_key(ioc: IOC) -> str:
    """
    Compute a normalized deduplication key for an IOC.

    Keys are (type, normalized_value) to prevent false-positive dedup
    between a domain and a URL that happens to share a hostname.
    """
    value = ioc.value.strip()

    # Type-specific normalization
    if ioc.ioc_type in (IOCType.DOMAIN, IOCType.EMAIL):
        value = value.lower()
    elif ioc.ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
        value = value.lower()
    elif ioc.ioc_type == IOCType.URL:
        # Normalize trailing slash and lowercase scheme+host
        import re
        m = re.match(r"(?P<scheme>https?://[^/]+)(?P<path>.*)", value, re.IGNORECASE)
        if m:
            value = m.group("scheme").lower() + m.group("path")

    return f"{ioc.ioc_type.value}:{value}"
