"""
tests/test_stix_processor.py — Tests for STIX 2.1 bundle generation and parsing.

Author: Edward Marez
License: MIT
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from threatintel.ioc_types import IOC, IOCType, ThreatCategory
from threatintel.stix_processor import (
    STIXProcessor,
    ioc_to_stix_pattern,
    ioc_to_stix_indicator,
    build_malware_object,
    build_attack_pattern,
    build_relationship,
    build_identity,
    _score_to_stix_confidence,
    _dt_to_stix,
    _new_stix_id,
)


def make_ioc(value: str, ioc_type: IOCType = None, **kwargs) -> IOC:
    """Helper to create IOC objects for testing."""
    ioc = IOC(
        value=value,
        ioc_type=ioc_type or IOCType.UNKNOWN,
        feed_sources=["test_feed"],
        **kwargs
    )
    return ioc


class TestStixIDGeneration(unittest.TestCase):
    def test_id_format(self):
        stix_id = _new_stix_id("indicator")
        self.assertTrue(stix_id.startswith("indicator--"))
        parts = stix_id.split("--")
        self.assertEqual(len(parts), 2)
        # UUID part should be 36 chars
        self.assertEqual(len(parts[1]), 36)

    def test_unique_ids(self):
        ids = {_new_stix_id("indicator") for _ in range(100)}
        self.assertEqual(len(ids), 100)


class TestStixPattern(unittest.TestCase):
    def test_ipv4_pattern(self):
        ioc = make_ioc("185.220.101.47", IOCType.IPV4)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertEqual(pattern, "[ipv4-addr:value = '185.220.101.47']")

    def test_ipv6_pattern(self):
        ioc = make_ioc("2001:db8::1", IOCType.IPV6)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertEqual(pattern, "[ipv6-addr:value = '2001:db8::1']")

    def test_domain_pattern(self):
        ioc = make_ioc("evil.com", IOCType.DOMAIN)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertEqual(pattern, "[domain-name:value = 'evil.com']")

    def test_url_pattern(self):
        ioc = make_ioc("http://evil.com/gate.php", IOCType.URL)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertEqual(pattern, "[url:value = 'http://evil.com/gate.php']")

    def test_md5_pattern(self):
        ioc = make_ioc("d41d8cd98f00b204e9800998ecf8427e", IOCType.MD5)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertIn("file:hashes.'MD5'", pattern)
        self.assertIn("d41d8cd98f00b204e9800998ecf8427e", pattern)

    def test_sha1_pattern(self):
        ioc = make_ioc("da39a3ee5e6b4b0d3255bfef95601890afd80709", IOCType.SHA1)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertIn("SHA-1", pattern)

    def test_sha256_pattern(self):
        ioc = make_ioc("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", IOCType.SHA256)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertIn("SHA-256", pattern)

    def test_email_pattern(self):
        ioc = make_ioc("attacker@evil.xyz", IOCType.EMAIL)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertIn("email-addr:value", pattern)
        self.assertIn("attacker@evil.xyz", pattern)

    def test_unknown_type_returns_none(self):
        ioc = make_ioc("not_classifiable", IOCType.UNKNOWN)
        pattern = ioc_to_stix_pattern(ioc)
        self.assertIsNone(pattern)


class TestStixIndicatorBuilder(unittest.TestCase):
    def test_indicator_structure(self):
        ioc = make_ioc("185.220.101.47", IOCType.IPV4,
                       reputation_score=75,
                       threat_categories=[ThreatCategory.MALWARE_C2])
        indicator = ioc_to_stix_indicator(ioc)
        self.assertIsNotNone(indicator)
        self.assertEqual(indicator["type"], "indicator")
        self.assertEqual(indicator["spec_version"], "2.1")
        self.assertIn("pattern", indicator)
        self.assertIn("pattern_type", indicator)
        self.assertEqual(indicator["pattern_type"], "stix")
        self.assertIn("valid_from", indicator)
        self.assertIn("indicator_types", indicator)
        self.assertIn("labels", indicator)

    def test_indicator_id_format(self):
        ioc = make_ioc("evil.com", IOCType.DOMAIN)
        indicator = ioc_to_stix_indicator(ioc)
        self.assertTrue(indicator["id"].startswith("indicator--"))

    def test_indicator_with_campaign(self):
        ioc = make_ioc("evil.com", IOCType.DOMAIN, campaign="TestCampaign")
        indicator = ioc_to_stix_indicator(ioc)
        self.assertIn("TestCampaign", indicator["description"])

    def test_indicator_with_mitre(self):
        ioc = make_ioc("evil.com", IOCType.DOMAIN, mitre_techniques=["T1071.001"])
        indicator = ioc_to_stix_indicator(ioc)
        ext_refs = indicator.get("external_references", [])
        self.assertEqual(len(ext_refs), 1)
        self.assertEqual(ext_refs[0]["external_id"], "T1071.001")
        self.assertEqual(ext_refs[0]["source_name"], "mitre-attack")

    def test_indicator_returns_none_for_unknown(self):
        ioc = make_ioc("not_classifiable", IOCType.UNKNOWN)
        indicator = ioc_to_stix_indicator(ioc)
        self.assertIsNone(indicator)

    def test_created_by_ref_included(self):
        ioc = make_ioc("evil.com", IOCType.DOMAIN)
        identity_id = "identity--test-123"
        indicator = ioc_to_stix_indicator(ioc, created_by_ref=identity_id)
        self.assertEqual(indicator["created_by_ref"], identity_id)


class TestStixObjectBuilders(unittest.TestCase):
    def test_malware_object(self):
        mal = build_malware_object("TestMalware", "backdoor", "Test description")
        self.assertEqual(mal["type"], "malware")
        self.assertEqual(mal["spec_version"], "2.1")
        self.assertEqual(mal["name"], "TestMalware")
        self.assertIn("malware_types", mal)
        self.assertIsInstance(mal["is_family"], bool)

    def test_attack_pattern_object(self):
        ap = build_attack_pattern("Application Layer Protocol", "T1071.001")
        self.assertEqual(ap["type"], "attack-pattern")
        self.assertEqual(ap["name"], "Application Layer Protocol")
        ext_refs = ap["external_references"]
        self.assertEqual(ext_refs[0]["external_id"], "T1071.001")
        self.assertIn("attack.mitre.org", ext_refs[0]["url"])

    def test_relationship_object(self):
        src = "indicator--test-1"
        tgt = "malware--test-2"
        rel = build_relationship(src, tgt, "indicates")
        self.assertEqual(rel["type"], "relationship")
        self.assertEqual(rel["relationship_type"], "indicates")
        self.assertEqual(rel["source_ref"], src)
        self.assertEqual(rel["target_ref"], tgt)

    def test_identity_object(self):
        identity = build_identity("Test Platform")
        self.assertEqual(identity["type"], "identity")
        self.assertEqual(identity["name"], "Test Platform")
        self.assertIn("identity_class", identity)

    def test_confidence_conversion(self):
        self.assertEqual(_score_to_stix_confidence(75), 75)
        self.assertEqual(_score_to_stix_confidence(0), 0)
        self.assertEqual(_score_to_stix_confidence(100), 100)
        self.assertEqual(_score_to_stix_confidence(150), 100)  # clamped
        self.assertEqual(_score_to_stix_confidence(-10), 0)    # clamped


class TestSTIXProcessorBundleGeneration(unittest.TestCase):
    def setUp(self):
        self.processor = STIXProcessor()
        self.now = datetime.now(timezone.utc)

    def make_test_iocs(self):
        return [
            IOC("185.220.101.47", IOCType.IPV4, feed_sources=["f1"],
                campaign="TestCampaign", threat_categories=[ThreatCategory.MALWARE_C2],
                reputation_score=80, mitre_techniques=["T1071.001"],
                first_seen=self.now, last_seen=self.now),
            IOC("evil.com", IOCType.DOMAIN, feed_sources=["f1"],
                campaign="TestCampaign", threat_categories=[ThreatCategory.MALWARE_C2],
                reputation_score=65, mitre_techniques=["T1583.001"],
                first_seen=self.now, last_seen=self.now),
            IOC("d41d8cd98f00b204e9800998ecf8427e", IOCType.MD5, feed_sources=["f2"],
                campaign="TestCampaign", threat_categories=[ThreatCategory.MALWARE_C2],
                reputation_score=10, first_seen=self.now, last_seen=self.now),
            IOC("attacker@evil.com", IOCType.EMAIL, feed_sources=["f1"],
                threat_categories=[ThreatCategory.PHISHING],
                reputation_score=55, first_seen=self.now, last_seen=self.now),
        ]

    def test_bundle_structure(self):
        iocs = self.make_test_iocs()
        bundle = self.processor.generate_bundle(iocs)

        self.assertEqual(bundle["type"], "bundle")
        self.assertEqual(bundle["spec_version"], "2.1")
        self.assertIn("id", bundle)
        self.assertTrue(bundle["id"].startswith("bundle--"))
        self.assertIsInstance(bundle["objects"], list)
        self.assertGreater(len(bundle["objects"]), 0)

    def test_bundle_contains_identity(self):
        bundle = self.processor.generate_bundle(self.make_test_iocs())
        types = [o["type"] for o in bundle["objects"]]
        self.assertIn("identity", types)

    def test_bundle_contains_indicators(self):
        bundle = self.processor.generate_bundle(self.make_test_iocs())
        indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
        self.assertGreater(len(indicators), 0)

    def test_bundle_contains_malware(self):
        bundle = self.processor.generate_bundle(self.make_test_iocs(), include_malware=True)
        malware_objs = [o for o in bundle["objects"] if o["type"] == "malware"]
        self.assertGreater(len(malware_objs), 0)

    def test_bundle_contains_relationships(self):
        bundle = self.processor.generate_bundle(self.make_test_iocs())
        rels = [o for o in bundle["objects"] if o["type"] == "relationship"]
        self.assertGreater(len(rels), 0)

    def test_bundle_validation_passes(self):
        bundle = self.processor.generate_bundle(self.make_test_iocs())
        is_valid, errors = self.processor.validate_bundle(bundle)
        self.assertTrue(is_valid, f"Validation errors: {errors}")
        self.assertEqual(len(errors), 0)

    def test_bundle_serializable(self):
        bundle = self.processor.generate_bundle(self.make_test_iocs())
        # Should serialize without errors
        json_str = json.dumps(bundle, default=str)
        reloaded = json.loads(json_str)
        self.assertEqual(reloaded["type"], "bundle")

    def test_save_and_load_bundle(self):
        tmpdir = tempfile.mkdtemp()
        bundle = self.processor.generate_bundle(self.make_test_iocs())
        path = os.path.join(tmpdir, "test_bundle.json")
        self.processor.save_bundle(bundle, path)

        with open(path) as f:
            loaded = json.load(f)
        self.assertEqual(loaded["type"], "bundle")
        self.assertEqual(len(loaded["objects"]), len(bundle["objects"]))

    def test_parse_bundle_file(self):
        sample = Path(__file__).parent.parent / "feeds" / "sample_stix_bundle.json"
        if not sample.exists():
            self.skipTest("sample_stix_bundle.json not found")
        iocs = self.processor.parse_bundle_file(str(sample))
        self.assertGreater(len(iocs), 0)
        self.assertTrue(all(isinstance(i, IOC) for i in iocs))


class TestBundleValidation(unittest.TestCase):
    def setUp(self):
        self.processor = STIXProcessor()

    def test_validates_correct_bundle(self):
        bundle = {
            "type": "bundle",
            "id": "bundle--test",
            "spec_version": "2.1",
            "objects": []
        }
        is_valid, errors = self.processor.validate_bundle(bundle)
        self.assertTrue(is_valid)
        self.assertEqual(errors, [])

    def test_catches_wrong_type(self):
        bundle = {"type": "not-bundle", "spec_version": "2.1", "objects": []}
        is_valid, errors = self.processor.validate_bundle(bundle)
        self.assertFalse(is_valid)

    def test_catches_wrong_spec_version(self):
        bundle = {"type": "bundle", "spec_version": "1.0", "objects": []}
        is_valid, errors = self.processor.validate_bundle(bundle)
        self.assertFalse(is_valid)

    def test_catches_missing_indicator_fields(self):
        bundle = {
            "type": "bundle",
            "spec_version": "2.1",
            "id": "bundle--test",
            "objects": [
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--test",
                    # Missing: pattern, pattern_type, valid_from
                }
            ]
        }
        is_valid, errors = self.processor.validate_bundle(bundle)
        self.assertFalse(is_valid)
        self.assertTrue(any("pattern" in e for e in errors))


if __name__ == "__main__":
    unittest.main(verbosity=2)
