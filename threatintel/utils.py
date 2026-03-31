"""
utils.py — Shared utilities for the ThreatIntel platform.

Includes:
  - Colored terminal output helpers
  - Progress and summary formatters
  - JSON serialization helpers (datetime-aware)
  - File path utilities
  - IOC batch processing pipeline helper

Author: Edward Marez
License: MIT
"""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Terminal color codes (ANSI — disabled on non-TTY)
# ---------------------------------------------------------------------------

def _supports_color() -> bool:
    """Return True if stdout supports ANSI color codes."""
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


_COLOR = _supports_color()

class C:
    """ANSI color constants."""
    RESET = "\033[0m" if _COLOR else ""
    BOLD = "\033[1m" if _COLOR else ""
    DIM = "\033[2m" if _COLOR else ""

    RED = "\033[91m" if _COLOR else ""
    YELLOW = "\033[93m" if _COLOR else ""
    GREEN = "\033[92m" if _COLOR else ""
    BLUE = "\033[94m" if _COLOR else ""
    CYAN = "\033[96m" if _COLOR else ""
    MAGENTA = "\033[95m" if _COLOR else ""
    WHITE = "\033[97m" if _COLOR else ""
    GRAY = "\033[90m" if _COLOR else ""


def print_header(title: str) -> None:
    """Print a styled section header."""
    width = 70
    bar = "═" * width
    print(f"\n{C.BOLD}{C.BLUE}{bar}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}  {title}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}{bar}{C.RESET}\n")


def print_success(msg: str) -> None:
    print(f"{C.GREEN}  ✓  {msg}{C.RESET}")


def print_error(msg: str) -> None:
    print(f"{C.RED}  ✗  {msg}{C.RESET}", file=sys.stderr)


def print_warning(msg: str) -> None:
    print(f"{C.YELLOW}  ⚠  {msg}{C.RESET}")


def print_info(msg: str) -> None:
    print(f"{C.CYAN}  ℹ  {msg}{C.RESET}")


def print_kv(key: str, value: Any, width: int = 28) -> None:
    """Print a key-value pair with aligned formatting."""
    key_s = f"{C.GRAY}{key:<{width}}{C.RESET}"
    print(f"  {key_s}{value}")


def score_color(score: int) -> str:
    """Return ANSI color code for a reputation score."""
    if score >= 80:
        return C.RED
    elif score >= 60:
        return C.YELLOW
    elif score >= 40:
        return C.MAGENTA
    elif score >= 20:
        return C.GRAY
    else:
        return C.GREEN


def score_label(score: int) -> str:
    """Return score band label."""
    if score >= 80:
        return "CRITICAL"
    elif score >= 60:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    elif score >= 20:
        return "LOW"
    else:
        return "BENIGN"


def print_ioc_summary(ioc: Any) -> None:
    """Print a formatted summary of a single IOC."""
    color = score_color(ioc.reputation_score)
    label = score_label(ioc.reputation_score)
    print(f"\n  {C.BOLD}{C.WHITE}{ioc.value}{C.RESET}")
    print(f"  {'─' * 60}")
    print_kv("Type", ioc.ioc_type.value.upper())
    print_kv("Score", f"{color}{C.BOLD}{ioc.reputation_score}/100 [{label}]{C.RESET}")
    print_kv("Status", ioc.status.value)
    print_kv("Campaign", ioc.campaign or "Unattributed")
    print_kv("Feed Sources", ", ".join(ioc.feed_sources) or "—")
    print_kv("First Seen", _fmt_dt(ioc.first_seen))
    print_kv("Last Seen", _fmt_dt(ioc.last_seen))
    if ioc.threat_categories:
        print_kv("Threat Categories", ", ".join(c.value for c in ioc.threat_categories))
    if ioc.mitre_techniques:
        print_kv("MITRE ATT&CK", ", ".join(ioc.mitre_techniques))
    if ioc.tags:
        print_kv("Tags", " ".join(f"[{t}]" for t in ioc.tags[:8]))
    if ioc.enrichment:
        _print_enrichment(ioc)


def _fmt_dt(dt: Optional[datetime]) -> str:
    if dt is None:
        return "—"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def _print_enrichment(ioc: Any) -> None:
    """Print relevant enrichment fields."""
    enrich = ioc.enrichment

    # Network info for IPs
    network = enrich.get("network", {})
    if network:
        flags = []
        if network.get("is_private"):
            flags.append(f"{C.GREEN}private{C.RESET}")
        if network.get("is_bogon"):
            flags.append(f"{C.YELLOW}bogon{C.RESET}")
        if network.get("possible_tor_exit"):
            flags.append(f"{C.RED}tor-exit{C.RESET}")
        if flags:
            print_kv("Network Flags", " ".join(flags))

    geo = enrich.get("geolocation", {})
    if geo and geo.get("country") != "UNKNOWN":
        print_kv("Geolocation", f"{geo['country']} / {geo['asn']} / {geo['org']}")
        print_kv("RDAP Hint", geo.get("rdap_hint", ""))

    # Domain analysis
    domain_analysis = enrich.get("domain_analysis", {})
    if domain_analysis:
        dga = domain_analysis.get("dga_score", 0)
        if dga > 0.2:
            print_kv("DGA Score", f"{C.YELLOW}{dga:.3f}{C.RESET} (0=benign, 1=DGA)")
        if domain_analysis.get("dga_candidate"):
            print_warning("High entropy — possible DGA (algorithmically-generated) domain")

    # Score breakdown
    breakdown = enrich.get("score_breakdown", {})
    if breakdown:
        print_kv("Score Breakdown", "")
        for factor, pts in breakdown.items():
            bar = "█" * max(0, int(pts))
            print(f"    {C.GRAY}{factor:<22}{C.RESET} {pts:>6.1f}  {C.CYAN}{bar}{C.RESET}")


def print_statistics(stats: Dict[str, Any]) -> None:
    """Print feed manager statistics in a readable format."""
    print_header("Feed Statistics")
    print_kv("Total IOCs", stats.get("total", 0))
    print_kv("Active", stats.get("active", 0))
    print_kv("Expired", stats.get("expired", 0))
    print_kv("Multi-feed IOCs", stats.get("multi_feed_iocs", 0))
    print_kv("Avg Reputation Score", stats.get("avg_reputation_score", 0))
    print_kv("Feeds Ingested", stats.get("feeds_ingested", 0))

    by_type = stats.get("by_type", {})
    if by_type:
        print(f"\n  {C.BOLD}IOC Type Distribution:{C.RESET}")
        for t, count in sorted(by_type.items(), key=lambda x: -x[1]):
            bar = "▓" * min(40, count)
            print(f"    {t:<12} {count:>5}  {C.BLUE}{bar}{C.RESET}")


# ---------------------------------------------------------------------------
# JSON serialization
# ---------------------------------------------------------------------------

class DateTimeEncoder(json.JSONEncoder):
    """JSON encoder that handles datetime objects."""

    def default(self, obj: Any) -> Any:
        if isinstance(obj, datetime):
            if obj.tzinfo is None:
                obj = obj.replace(tzinfo=timezone.utc)
            return obj.isoformat()
        return super().default(obj)


def dump_json(data: Any, path: str, indent: int = 2) -> str:
    """Write JSON data to a file with datetime support."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=indent, cls=DateTimeEncoder, ensure_ascii=False)
    return path


def load_json(path: str) -> Any:
    """Load JSON data from a file."""
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
# Pipeline helper
# ---------------------------------------------------------------------------

def run_full_pipeline(
    feeds_dir: str,
    confidence: int = 3,
    ttl_days: int = 90,
    verbose: bool = True,
) -> Dict[str, Any]:
    """
    Run the complete ThreatIntel processing pipeline on a directory of feeds.

    Steps:
      1. Ingest all feeds from directory
      2. Enrich all IOCs
      3. Map MITRE ATT&CK techniques
      4. Score reputation
      5. Correlate across feeds

    Returns a dict with: feed_manager, iocs, correlation_report, stats
    """
    from .feed_manager import FeedManager
    from .enrichment_engine import EnrichmentEngine
    from .reputation_scorer import ReputationScorer
    from .mitre_mapper import MitreMapper
    from .correlator import Correlator

    if verbose:
        print_header("ThreatIntel Processing Pipeline")
        print_info(f"Ingesting feeds from: {feeds_dir}")

    mgr = FeedManager(default_ttl_days=ttl_days)
    results = mgr.ingest_directory(feeds_dir, confidence=confidence)

    if verbose:
        for fname, res in results.items():
            if res["status"] == "ok":
                print_success(f"{fname}: {res['ioc_count']} IOCs ({res['format']})")
            else:
                print_error(f"{fname}: {res.get('error', 'unknown error')}")

    iocs = mgr.get_active_iocs()
    if verbose:
        print_info(f"Total active IOCs after deduplication: {len(iocs)}")

    # Enrich
    if verbose:
        print_info("Enriching IOCs...")
    engine = EnrichmentEngine()
    engine.enrich_batch(iocs)

    # Map MITRE
    if verbose:
        print_info("Mapping MITRE ATT&CK techniques...")
    mapper = MitreMapper()
    mapper.map_batch(iocs, assign=True)

    # Score
    if verbose:
        print_info("Scoring reputation...")
    scorer = ReputationScorer(feed_confidence_map=mgr.feed_confidence_map())
    scorer.score_batch(iocs)

    # Correlate
    if verbose:
        print_info("Running correlation analysis...")
    correlator = Correlator()
    corr_report = correlator.correlate(iocs)

    stats = mgr.statistics()

    if verbose:
        print_statistics(stats)
        score_stats = scorer.score_statistics(iocs)
        print_info(
            f"Correlation: {corr_report.summary['total_clusters']} clusters, "
            f"{corr_report.summary['overlapping_ioc_count']} overlapping IOCs"
        )

    return {
        "feed_manager": mgr,
        "iocs": iocs,
        "correlation_report": corr_report,
        "stats": stats,
    }
