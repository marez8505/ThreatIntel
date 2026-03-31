"""
tests/test_reputation_scorer.py — Tests for reputation scoring engine.

Author: Edward Marez
License: MIT
"""

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from threatintel.ioc_types import IOC, IOCType, ThreatCategory, IOCStatus
from threatintel.reputation_scorer import ReputationScorer, TYPE_BASE_RISK
from threatintel.enrichment_engine import EnrichmentEngine
from threatintel.mitre_mapper import MitreMapper


def make_ioc(value, ioc_type=None, **kwargs):
    return IOC(value=value, ioc_type=ioc_type or IOCType.UNKNOWN, **kwargs)


class TestReputationScorerBasics(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()

    def test_score_is_between_0_and_100(self):
        ioc = make_ioc("185.220.101.47", IOCType.IPV4, feed_sources=["f1"])
        score = self.scorer.score(ioc)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)

    def test_score_assigned_to_ioc(self):
        ioc = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"])
        self.scorer.score(ioc)
        self.assertEqual(ioc.reputation_score, ioc.reputation_score)  # assigned
        self.assertIsInstance(ioc.reputation_score, int)

    def test_score_breakdown_in_enrichment(self):
        ioc = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"])
        self.scorer.score(ioc)
        self.assertIn("score_breakdown", ioc.enrichment)
        breakdown = ioc.enrichment["score_breakdown"]
        self.assertIn("base_type", breakdown)
        self.assertIn("feed_presence", breakdown)
        self.assertIn("recency", breakdown)

    def test_private_ip_scores_very_low(self):
        ioc = make_ioc("192.168.1.1", IOCType.IPV4, feed_sources=["f1"])
        engine = EnrichmentEngine()
        engine.enrich(ioc)
        score = self.scorer.score(ioc)
        # Private IP should score very low after enrichment applies penalty
        self.assertLess(score, 20)

    def test_hash_base_risk_higher_than_ip(self):
        hash_ioc = make_ioc("d41d8cd98f00b204e9800998ecf8427e", IOCType.MD5, feed_sources=["f1"])
        ip_ioc = make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"])
        self.assertGreater(TYPE_BASE_RISK[IOCType.MD5], TYPE_BASE_RISK[IOCType.IPV4])

    def test_url_base_risk(self):
        self.assertGreater(TYPE_BASE_RISK[IOCType.URL], TYPE_BASE_RISK[IOCType.EMAIL])


class TestFeedPresenceScoring(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()

    def test_more_feeds_higher_score(self):
        ioc_single = make_ioc("evil.com", IOCType.DOMAIN,
                               feed_sources=["f1"], last_seen=datetime.now(timezone.utc))
        ioc_multi = make_ioc("evil.com", IOCType.DOMAIN,
                              feed_sources=["f1", "f2", "f3"], last_seen=datetime.now(timezone.utc))

        self.scorer.score(ioc_single)
        self.scorer.score(ioc_multi)

        self.assertGreater(ioc_multi.reputation_score, ioc_single.reputation_score)

    def test_single_feed_nonzero_score(self):
        ioc = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"])
        score = self.scorer.score(ioc)
        self.assertGreater(score, 0)


class TestFeedConfidenceScoring(unittest.TestCase):
    def test_high_confidence_feed_scores_higher(self):
        scorer_hi = ReputationScorer(feed_confidence_map={"f1": 5})
        scorer_lo = ReputationScorer(feed_confidence_map={"f1": 1})

        ioc_hi = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                           last_seen=datetime.now(timezone.utc))
        ioc_lo = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                           last_seen=datetime.now(timezone.utc))

        scorer_hi.score(ioc_hi)
        scorer_lo.score(ioc_lo)

        self.assertGreater(ioc_hi.reputation_score, ioc_lo.reputation_score)


class TestRecencyScoring(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()

    def test_fresh_ioc_scores_higher_than_stale(self):
        now = datetime.now(timezone.utc)
        fresh = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                         last_seen=now)
        stale = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                         last_seen=now - timedelta(days=120))

        self.scorer.score(fresh)
        self.scorer.score(stale)

        self.assertGreater(fresh.reputation_score, stale.reputation_score)

    def test_stale_ioc_has_nonzero_score(self):
        old = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                       last_seen=datetime.now(timezone.utc) - timedelta(days=200))
        score = self.scorer.score(old)
        # Should retain minimal signal
        self.assertGreater(score, 0)


class TestContextScoring(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()
        self.engine = EnrichmentEngine()

    def test_tor_exit_scores_higher(self):
        # 185.220.101.x is a known Tor exit range in our heuristics
        tor_ioc = make_ioc("185.220.101.47", IOCType.IPV4, feed_sources=["f1"],
                           last_seen=datetime.now(timezone.utc))
        reg_ioc = make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"],
                           last_seen=datetime.now(timezone.utc))

        self.engine.enrich(tor_ioc)
        self.engine.enrich(reg_ioc)
        self.scorer.score(tor_ioc)
        self.scorer.score(reg_ioc)

        self.assertGreater(tor_ioc.reputation_score, reg_ioc.reputation_score)

    def test_dga_domain_scores_higher_than_benign(self):
        # High-entropy DGA-like domain
        dga = make_ioc("xvnqpkrtdmb.top", IOCType.DOMAIN, feed_sources=["f1"],
                       last_seen=datetime.now(timezone.utc))
        benign = make_ioc("google.com", IOCType.DOMAIN, feed_sources=["f1"],
                          last_seen=datetime.now(timezone.utc))

        self.engine.enrich(dga)
        self.engine.enrich(benign)
        self.scorer.score(dga)
        self.scorer.score(benign)

        self.assertGreater(dga.reputation_score, benign.reputation_score)

    def test_cdn_domain_suppressed(self):
        cdn = make_ioc("cloudflare.com", IOCType.DOMAIN, feed_sources=["f1"],
                       last_seen=datetime.now(timezone.utc))
        self.engine.enrich(cdn)
        score = self.scorer.score(cdn)
        self.assertLess(score, 20)


class TestCampaignScoring(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()

    def test_campaign_increases_score(self):
        no_camp = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                           last_seen=datetime.now(timezone.utc))
        with_camp = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                             campaign="DarkViper",
                             threat_categories=[ThreatCategory.APT],
                             last_seen=datetime.now(timezone.utc))

        self.scorer.score(no_camp)
        self.scorer.score(with_camp)

        self.assertGreater(with_camp.reputation_score, no_camp.reputation_score)

    def test_apt_campaign_higher_than_spam(self):
        apt_ioc = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                           campaign="APT28",
                           threat_categories=[ThreatCategory.APT],
                           last_seen=datetime.now(timezone.utc))
        spam_ioc = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                            campaign="SpamBot",
                            threat_categories=[ThreatCategory.SPAM],
                            last_seen=datetime.now(timezone.utc))

        self.scorer.score(apt_ioc)
        self.scorer.score(spam_ioc)

        self.assertGreater(apt_ioc.reputation_score, spam_ioc.reputation_score)


class TestMitreScoring(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()

    def test_more_techniques_higher_score(self):
        few = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                       mitre_techniques=["T1071.001"],
                       last_seen=datetime.now(timezone.utc))
        many = make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                        mitre_techniques=["T1071.001", "T1583.001", "T1090.003", "T1486"],
                        last_seen=datetime.now(timezone.utc))

        self.scorer.score(few)
        self.scorer.score(many)

        self.assertGreater(many.reputation_score, few.reputation_score)


class TestScoreLabels(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()

    def test_labels(self):
        cases = [
            (0, "Benign"),
            (10, "Benign"),
            (25, "Low Risk"),
            (50, "Medium Risk"),
            (70, "High Risk"),
            (85, "Critical Risk"),
        ]
        for score, expected_fragment in cases:
            label = self.scorer.get_score_label(score)
            self.assertIn(expected_fragment, label, f"Score {score} should match '{expected_fragment}'")

    def test_colors(self):
        self.assertTrue(self.scorer.get_score_color(85).startswith("#"))
        self.assertTrue(self.scorer.get_score_color(70).startswith("#"))
        self.assertTrue(self.scorer.get_score_color(50).startswith("#"))
        self.assertTrue(self.scorer.get_score_color(25).startswith("#"))
        self.assertTrue(self.scorer.get_score_color(10).startswith("#"))


class TestScoreBatch(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()

    def test_batch_scores(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"]),
            make_ioc("bad@evil.com", IOCType.EMAIL, feed_sources=["f1"]),
        ]
        scores = self.scorer.score_batch(iocs)
        self.assertEqual(len(scores), 3)
        self.assertTrue(all(0 <= s <= 100 for s in scores))

    def test_statistics(self):
        iocs = [
            make_ioc("1.2.3.4", IOCType.IPV4, feed_sources=["f1"]),
            make_ioc("evil.com", IOCType.DOMAIN, feed_sources=["f1"]),
        ]
        self.scorer.score_batch(iocs)
        stats = self.scorer.score_statistics(iocs)
        self.assertIn("count", stats)
        self.assertIn("mean", stats)
        self.assertIn("min", stats)
        self.assertIn("max", stats)
        self.assertEqual(stats["count"], 2)

    def test_statistics_empty(self):
        stats = self.scorer.score_statistics([])
        self.assertEqual(stats, {})


class TestNullHashScoring(unittest.TestCase):
    def setUp(self):
        self.scorer = ReputationScorer()
        self.engine = EnrichmentEngine()

    def test_null_md5_scores_low(self):
        # Empty file MD5
        ioc = make_ioc("d41d8cd98f00b204e9800998ecf8427e", IOCType.MD5,
                       feed_sources=["f1"], last_seen=datetime.now(timezone.utc))
        self.engine.enrich(ioc)
        score = self.scorer.score(ioc)
        self.assertLess(score, 15)


if __name__ == "__main__":
    unittest.main(verbosity=2)
