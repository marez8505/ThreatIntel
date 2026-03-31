"""
ThreatIntel — Threat Intelligence Aggregator and IOC Enrichment Platform
Author: Edward Marez
License: MIT

A professional-grade cyber threat intelligence platform demonstrating
Tier 2-3 SOC analyst capabilities including:
  - Multi-format IOC ingestion (STIX 2.1, CSV, JSON, OpenIOC, plaintext)
  - IOC enrichment with geolocation heuristics, WHOIS context, and DGA scoring
  - Cross-feed correlation to identify overlapping threat campaigns
  - MITRE ATT&CK technique mapping
  - Multi-signal reputation scoring (0-100)
  - Report generation with analyst-ready summaries
  - STIX 2.1 compliant export
"""

__version__ = "1.0.0"
__author__ = "Edward Marez"
__license__ = "MIT"

from .ioc_types import IOC, IOCType, IOCStatus
from .feed_manager import FeedManager
from .enrichment_engine import EnrichmentEngine
from .reputation_scorer import ReputationScorer
from .correlator import Correlator
from .stix_processor import STIXProcessor
from .report_generator import ReportGenerator

__all__ = [
    "IOC",
    "IOCType",
    "IOCStatus",
    "FeedManager",
    "EnrichmentEngine",
    "ReputationScorer",
    "Correlator",
    "STIXProcessor",
    "ReportGenerator",
]
