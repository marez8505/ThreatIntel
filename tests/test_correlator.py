"""
tests/test_correlator.py — Tests for IOC correlation engine.

Author: Edward Marez
License: MIT
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from threatintel.ioc_types import IOC, IOCType, ThreatCategory
from threatintel.correlator import Correlator, CorrelationCluster, CorrelationReport


def make_ioc(value, ioc_type=None, **kwargs):
    now = datetime.now(timezone.utc)
    return IOC(
        value=value,
        ioc_type=ioc_type or IOCType.UNKNOWN,
        first_seen=kwargs.pop("first_seen", now),
        last_seen=kwargs.pop("last_seen", now),
        **kwargs
    )


class TestCrossFeedException(unittest.TestCase):
    def setUp(self):
        self.correlator = Correlator()

    def test_cross_feed_exact_match(self):
        """IOC appearing in 2+ feeds should be clustered."""
        ioc1 = make_ioc("185.220.101.47", IOCType.IPV4, feed_sources=["f1"])
        ioc2 = make_ioc("185.220.101.47", IOCType.IPV4, feed_sources=["f2"])

        # Simulate FeedManager merge — same value, multiple feed sources
        merged = make_ioc("185.220.101.47", IOCType.IPV4, feed_sources=["f1", "f2"])

        report = self.correlator.correlate([merged])
        # Should be an overlapping IOC
        self.assertIn("185.220.101.47", report.overlapping_iocs)

    def test_different_feeds_produce_overlapping_ioc(self):
        iocs = [
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1", "f2"]),
            make_ioc("good.com", IOCType.DOMAIN, feed_sources=["f1"]),
        ]
        report = self.correlator.correlate(iocs)
        self.assertIn("evil.com", report.overlapping_iocs)
        self.assertNotIn("good.com", report.overlapping_iocs)

    def test_single_feed_ioc_not_overlapping(self):
        iocs = [make_ioc("unique.com", IOCType.DOMAIN, feed_sources=["f1"])]
        report = self.correlator.correlate(iocs)
        self.assertNotIn("unique.com", report.overlapping_iocs)


class TestCampaignCorrelation(unittest.TestCase):
    def setUp(self):
        self.correlator = Correlator()

    def test_campaign_cluster_formed(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"], campaign="DarkViper",
                     threat_categories=[ThreatCategory.MALWARE_C2]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"], campaign="DarkViper",
                     threat_categories=[ThreatCategory.MALWARE_C2]),
            make_ioc("other.com", IOCType.DOMAIN, feed_sources=["f2"], campaign="DarkViper",
                     threat_categories=[ThreatCategory.MALWARE_C2]),
        ]
        report = self.correlator.correlate(iocs)
        campaign_clusters = [c for c in report.clusters if c.method == "campaign_attribution"]
        self.assertGreater(len(campaign_clusters), 0)
        # Should have DarkViper in campaigns
        all_campaigns = set()
        for cluster in campaign_clusters:
            all_campaigns.update(cluster.campaigns)
        self.assertIn("DarkViper", all_campaigns)

    def test_different_campaigns_not_clustered(self):
        """IOCs from different campaigns should not be in the same campaign cluster."""
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"], campaign="CampaignA"),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f2"], campaign="CampaignB"),
        ]
        report = self.correlator.correlate(iocs)
        campaign_clusters = [c for c in report.clusters if c.method == "campaign_attribution"]
        # Should have at most 0 clusters since each campaign has only 1 IOC (min_cluster_size=2)
        for cluster in campaign_clusters:
            self.assertEqual(len(cluster.campaigns), 1)  # Each cluster is one campaign

    def test_minimum_cluster_size_respected(self):
        """Clusters with fewer than min_cluster_size IOCs should not appear."""
        iocs = [make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"], campaign="LonelyCampaign")]
        correlator = Correlator(min_cluster_size=2)
        report = correlator.correlate(iocs)
        # LonelyCampaign has only 1 IOC, should not form a cluster
        campaign_clusters = [c for c in report.clusters if c.method == "campaign_attribution"]
        lonely_clusters = [c for c in campaign_clusters if "LonelyCampaign" in c.campaigns]
        self.assertEqual(len(lonely_clusters), 0)


class TestSubnetCorrelation(unittest.TestCase):
    def setUp(self):
        self.correlator = Correlator(subnet_correlation=True)

    def test_subnet_cluster_for_same_24(self):
        iocs = [
            make_ioc("185.220.101.47", IOCType.IPV4, feed_sources=["f1"]),
            make_ioc("185.220.101.53", IOCType.IPV4, feed_sources=["f1"]),
            make_ioc("185.220.101.60", IOCType.IPV4, feed_sources=["f2"]),
        ]
        report = self.correlator.correlate(iocs)
        subnet_clusters = [c for c in report.clusters if c.method == "subnet_proximity"]
        self.assertGreater(len(subnet_clusters), 0)

    def test_different_subnets_not_clustered(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"]),
            make_ioc("5.6.7.8", IOCType.IPV4, feed_sources=["f2"]),
        ]
        report = self.correlator.correlate(iocs)
        subnet_clusters = [c for c in report.clusters if c.method == "subnet_proximity"]
        self.assertEqual(len(subnet_clusters), 0)

    def test_subnet_disabled(self):
        correlator = Correlator(subnet_correlation=False)
        iocs = [
            make_ioc("185.220.101.47", IOCType.IPV4, feed_sources=["f1"]),
            make_ioc("185.220.101.53", IOCType.IPV4, feed_sources=["f1"]),
            make_ioc("185.220.101.60", IOCType.IPV4, feed_sources=["f2"]),
        ]
        report = correlator.correlate(iocs)
        subnet_clusters = [c for c in report.clusters if c.method == "subnet_proximity"]
        self.assertEqual(len(subnet_clusters), 0)


class TestDomainPatternCorrelation(unittest.TestCase):
    def setUp(self):
        self.correlator = Correlator()

    def test_subdomain_clustering(self):
        """Domains sharing the same registered domain should be clustered."""
        iocs = [
            make_ioc("sub1.evil.com", IOCType.DOMAIN, feed_sources=["f1"]),
            make_ioc("sub2.evil.com", IOCType.DOMAIN, feed_sources=["f2"]),
        ]
        report = self.correlator.correlate(iocs)
        domain_clusters = [c for c in report.clusters if c.method == "domain_pattern"]
        self.assertGreater(len(domain_clusters), 0)

    def test_different_domains_not_clustered(self):
        iocs = [
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"]),
            make_ioc("benign.org", IOCType.DOMAIN, feed_sources=["f2"]),
        ]
        report = self.correlator.correlate(iocs)
        domain_clusters = [c for c in report.clusters if c.method == "domain_pattern"]
        self.assertEqual(len(domain_clusters), 0)


class TestMitreCorrelation(unittest.TestCase):
    def setUp(self):
        self.correlator = Correlator()

    def test_shared_technique_cluster(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"],
                     mitre_techniques=["T1071.001", "T1090.003", "T1583.001"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f2"],
                     mitre_techniques=["T1071.001", "T1090.003", "T1486"]),
        ]
        report = self.correlator.correlate(iocs)
        mitre_clusters = [c for c in report.clusters if c.method == "mitre_technique"]
        self.assertGreater(len(mitre_clusters), 0)

    def test_no_shared_techniques_no_cluster(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"],
                     mitre_techniques=["T1071.001"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f2"],
                     mitre_techniques=["T1486"]),
        ]
        report = self.correlator.correlate(iocs)
        mitre_clusters = [c for c in report.clusters if c.method == "mitre_technique"]
        self.assertEqual(len(mitre_clusters), 0)


class TestFeedOverlapMatrix(unittest.TestCase):
    def test_matrix_contains_all_feeds(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["feed_a"]),
            make_ioc("5.6.7.8", IOCType.IPV4, feed_sources=["feed_b"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["feed_a", "feed_b"]),
        ]
        correlator = Correlator()
        report = correlator.correlate(iocs)
        matrix = report.feed_overlap_matrix

        self.assertIn("feed_a", matrix)
        self.assertIn("feed_b", matrix)
        # Overlap between feed_a and feed_b should be at least 1 (evil.com)
        self.assertGreaterEqual(matrix["feed_a"]["feed_b"], 1)
        self.assertGreaterEqual(matrix["feed_b"]["feed_a"], 1)

    def test_diagonal_is_feed_ioc_count(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["feed_x"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["feed_x"]),
        ]
        correlator = Correlator()
        report = correlator.correlate(iocs)
        matrix = report.feed_overlap_matrix
        # feed_x appears in 2 IOCs, so diagonal should be 2
        self.assertEqual(matrix["feed_x"]["feed_x"], 2)


class TestCorrelationReport(unittest.TestCase):
    def test_report_summary_fields(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f2"]),
        ]
        correlator = Correlator()
        report = correlator.correlate(iocs)

        self.assertIn("total_iocs", report.summary)
        self.assertIn("total_clusters", report.summary)
        self.assertIn("overlapping_ioc_count", report.summary)
        self.assertIn("feeds_represented", report.summary)
        self.assertEqual(report.summary["total_iocs"], 2)

    def test_report_save_and_load(self):
        tmpdir = tempfile.mkdtemp()
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1", "f2"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1", "f3"]),
        ]
        correlator = Correlator()
        report = correlator.correlate(iocs)
        path = os.path.join(tmpdir, "test_report.json")
        report.save(path)

        with open(path) as f:
            loaded = json.load(f)
        self.assertIn("summary", loaded)
        self.assertIn("clusters", loaded)
        self.assertIn("generated_at", loaded)
        self.assertIn("feed_overlap_matrix", loaded)

    def test_report_to_dict(self):
        iocs = [make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1", "f2"])]
        correlator = Correlator()
        report = correlator.correlate(iocs)
        d = report.to_dict()
        self.assertIsInstance(d, dict)
        self.assertIsInstance(d["clusters"], list)
        self.assertIsInstance(d["overlapping_iocs"], list)


class TestCorrelationCluster(unittest.TestCase):
    def test_cluster_properties(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"], campaign="TestCamp",
                     threat_categories=[ThreatCategory.MALWARE_C2],
                     mitre_techniques=["T1071.001"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f2"], campaign="TestCamp",
                     threat_categories=[ThreatCategory.MALWARE_C2],
                     mitre_techniques=["T1583.001"]),
        ]
        cluster = CorrelationCluster("TEST-001", "test_method", iocs, notes="Test cluster")

        self.assertEqual(cluster.cluster_id, "TEST-001")
        self.assertEqual(cluster.method, "test_method")
        self.assertEqual(cluster.ioc_count, 2)
        self.assertEqual(cluster.feed_count, 2)
        self.assertIn("TestCamp", cluster.campaigns)
        self.assertIn("T1071.001", cluster.mitre_techniques)
        self.assertIn("T1583.001", cluster.mitre_techniques)
        self.assertIn(ThreatCategory.MALWARE_C2, cluster.threat_categories)

    def test_cluster_to_dict(self):
        iocs = [make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"])]
        cluster = CorrelationCluster("ID-001", "test", iocs)
        d = cluster.to_dict()
        self.assertEqual(d["cluster_id"], "ID-001")
        self.assertIn("ioc_values", d)
        self.assertIn("feeds", d)
        self.assertIn("confidence_score", d)


class TestFullCorrelationWithSampleFeeds(unittest.TestCase):
    def test_sample_feeds_produce_correlations(self):
        feeds_dir = Path(__file__).parent.parent / "feeds"
        if not (feeds_dir / "sample_feed_1.csv").exists():
            self.skipTest("Sample feeds not found")

        from threatintel.feed_manager import FeedManager
        from threatintel.enrichment_engine import EnrichmentEngine
        from threatintel.mitre_mapper import MitreMapper
        from threatintel.reputation_scorer import ReputationScorer

        mgr = FeedManager()
        mgr.ingest_directory(str(feeds_dir))
        iocs = mgr.get_active_iocs()

        engine = EnrichmentEngine()
        engine.enrich_batch(iocs)

        mapper = MitreMapper()
        mapper.map_batch(iocs)

        scorer = ReputationScorer(feed_confidence_map=mgr.feed_confidence_map())
        scorer.score_batch(iocs)

        correlator = Correlator()
        report = correlator.correlate(iocs)

        # With overlapping IOCs in our feeds, we should get correlations
        self.assertGreater(len(report.overlapping_iocs), 0)
        self.assertGreater(report.summary["total_clusters"], 0)
        self.assertGreater(report.summary["total_iocs"], 0)

        # Feed overlap matrix should have entries
        self.assertGreater(len(report.feed_overlap_matrix), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
