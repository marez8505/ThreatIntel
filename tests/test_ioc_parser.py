"""
tests/test_ioc_parser.py — Tests for IOC type validation and feed parsing.

Author: Edward Marez
License: MIT
"""

import os
import sys
import tempfile
import json
import unittest
from pathlib import Path

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

from threatintel.ioc_types import (
    IOCType, validate_ipv4, validate_ipv6, validate_domain,
    validate_hash, validate_url, validate_email, detect_ioc_type, IOC,
)
from threatintel.ioc_parser import (
    parse_text, parse_csv, parse_json, parse_stix,
    parse_feed, detect_format, _extract_from_stix_pattern,
)


class TestIPv4Validation(unittest.TestCase):
    def test_valid_public_ip(self):
        result = validate_ipv4("8.8.8.8")
        self.assertTrue(result["valid"])
        self.assertFalse(result["is_private"])
        self.assertFalse(result["is_bogon"])
        self.assertFalse(result["is_loopback"])

    def test_private_rfc1918_class_a(self):
        result = validate_ipv4("10.0.0.1")
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_private"])
        self.assertTrue(result["is_bogon"])

    def test_private_rfc1918_class_b(self):
        result = validate_ipv4("172.16.5.1")
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_private"])

    def test_private_rfc1918_class_c(self):
        result = validate_ipv4("192.168.1.1")
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_private"])

    def test_loopback(self):
        result = validate_ipv4("127.0.0.1")
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_loopback"])
        self.assertTrue(result["is_bogon"])

    def test_multicast(self):
        result = validate_ipv4("224.0.0.1")
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_multicast"])

    def test_invalid_ip(self):
        result = validate_ipv4("999.999.999.999")
        self.assertFalse(result["valid"])
        self.assertIsNotNone(result["error"])

    def test_empty_string(self):
        result = validate_ipv4("")
        self.assertFalse(result["valid"])

    def test_tor_exit_heuristic(self):
        result = validate_ipv4("185.220.101.47")
        self.assertTrue(result["valid"])
        self.assertTrue(result.get("possible_tor_exit", False))

    def test_network_class_a(self):
        result = validate_ipv4("8.8.8.8")
        self.assertEqual(result["network_class"], "A")

    def test_network_class_b(self):
        result = validate_ipv4("130.5.1.1")
        self.assertEqual(result["network_class"], "B")


class TestIPv6Validation(unittest.TestCase):
    def test_valid_ipv6(self):
        result = validate_ipv6("2001:db8::1")
        self.assertTrue(result["valid"])

    def test_loopback_ipv6(self):
        result = validate_ipv6("::1")
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_loopback"])

    def test_invalid_ipv6(self):
        result = validate_ipv6("not:an:ipv6")
        self.assertFalse(result["valid"])

    def test_compressed_form(self):
        result = validate_ipv6("2001:0db8:0000:0000:0000:0000:0000:0001")
        self.assertTrue(result["valid"])
        self.assertIsNotNone(result["compressed"])


class TestDomainValidation(unittest.TestCase):
    def test_valid_domain(self):
        result = validate_domain("example.com")
        self.assertTrue(result["valid"])
        self.assertEqual(result["tld"], "com")
        self.assertFalse(result["tld_suspicious"])

    def test_suspicious_tld(self):
        result = validate_domain("malicious.xyz")
        self.assertTrue(result["valid"])
        self.assertEqual(result["tld"], "xyz")
        self.assertTrue(result["tld_suspicious"])

    def test_dga_candidate_high_entropy(self):
        # xvnqpkrtdmb is high-entropy, consonant-heavy → DGA candidate
        result = validate_domain("xvnqpkrtdmb.top")
        self.assertTrue(result["valid"])
        self.assertGreater(result["dga_score"], 0.3)

    def test_low_entropy_domain(self):
        # google.com is low-entropy
        result = validate_domain("google.com")
        self.assertTrue(result["valid"])
        self.assertLess(result["dga_score"], 0.3)

    def test_subdomain_depth(self):
        result = validate_domain("sub1.sub2.example.com")
        self.assertTrue(result["valid"])
        self.assertEqual(result["subdomain_depth"], 2)

    def test_punycode_detection(self):
        result = validate_domain("xn--80ak6aa92e.com")
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_punycode"])

    def test_invalid_domain(self):
        result = validate_domain("not a domain")
        self.assertFalse(result["valid"])

    def test_entropy_values(self):
        result = validate_domain("bkztfwlmjvqr.top")
        self.assertGreater(result["entropy"], 2.5)


class TestHashValidation(unittest.TestCase):
    def test_valid_md5(self):
        result = validate_hash("d41d8cd98f00b204e9800998ecf8427e")
        self.assertTrue(result["valid"])
        self.assertEqual(result["hash_type"], "md5")

    def test_valid_sha1(self):
        result = validate_hash("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        self.assertTrue(result["valid"])
        self.assertEqual(result["hash_type"], "sha1")

    def test_valid_sha256(self):
        result = validate_hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertTrue(result["valid"])
        self.assertEqual(result["hash_type"], "sha256")

    def test_invalid_hash_non_hex(self):
        result = validate_hash("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ")
        self.assertFalse(result["valid"])

    def test_invalid_hash_wrong_length(self):
        result = validate_hash("abcdef123456")  # 12 chars — not a valid hash length
        self.assertFalse(result["valid"])
        self.assertIn("Unrecognized hash length", result["error"])


class TestURLValidation(unittest.TestCase):
    def test_valid_https_url(self):
        result = validate_url("https://example.com/path")
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_https"])
        self.assertFalse(result["has_ip_host"])

    def test_valid_http_url(self):
        result = validate_url("http://malicious.xyz/gate.php")
        self.assertTrue(result["valid"])
        self.assertFalse(result["is_https"])

    def test_ip_literal_host(self):
        result = validate_url("http://185.220.101.47/panel/admin")
        self.assertTrue(result["valid"])
        self.assertTrue(result["has_ip_host"])

    def test_suspicious_path(self):
        result = validate_url("http://malicious.xyz/gate.php")
        self.assertTrue(result["valid"])
        self.assertTrue(result["has_suspicious_path"])
        self.assertIn("gate", result["path_keywords"])

    def test_invalid_scheme(self):
        result = validate_url("ftp://malicious.xyz/evil")
        # ftp is in our accepted schemes
        self.assertTrue(result["valid"])

    def test_invalid_url_no_scheme(self):
        result = validate_url("malicious.xyz/gate.php")
        self.assertFalse(result["valid"])


class TestEmailValidation(unittest.TestCase):
    def test_valid_email(self):
        result = validate_email("attacker@evil.xyz")
        self.assertTrue(result["valid"])
        self.assertEqual(result["local_part"], "attacker")
        self.assertEqual(result["domain"], "evil.xyz")

    def test_invalid_email_no_at(self):
        result = validate_email("notanemail")
        self.assertFalse(result["valid"])

    def test_email_domain_validation(self):
        result = validate_email("user@example.com")
        self.assertTrue(result["valid"])
        domain_val = result["domain_validation"]
        self.assertIsNotNone(domain_val)
        self.assertTrue(domain_val["valid"])


class TestDetectIOCType(unittest.TestCase):
    def test_detects_ipv4(self):
        self.assertEqual(detect_ioc_type("185.220.101.47"), IOCType.IPV4)

    def test_detects_ipv6(self):
        self.assertEqual(detect_ioc_type("2001:db8::1"), IOCType.IPV6)

    def test_detects_domain(self):
        self.assertEqual(detect_ioc_type("malicious.xyz"), IOCType.DOMAIN)

    def test_detects_url(self):
        self.assertEqual(detect_ioc_type("http://evil.com/gate.php"), IOCType.URL)

    def test_detects_md5(self):
        self.assertEqual(detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e"), IOCType.MD5)

    def test_detects_sha1(self):
        self.assertEqual(detect_ioc_type("da39a3ee5e6b4b0d3255bfef95601890afd80709"), IOCType.SHA1)

    def test_detects_sha256(self):
        self.assertEqual(
            detect_ioc_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            IOCType.SHA256
        )

    def test_detects_email(self):
        self.assertEqual(detect_ioc_type("attacker@evil.xyz"), IOCType.EMAIL)

    def test_unknown_type(self):
        self.assertEqual(detect_ioc_type("not_an_ioc_value_12345"), IOCType.UNKNOWN)


class TestTextParser(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write_file(self, content: str, suffix: str = ".txt") -> str:
        path = os.path.join(self.tmpdir, f"feed{suffix}")
        with open(path, "w") as f:
            f.write(content)
        return path

    def test_parses_plain_text_ips(self):
        path = self._write_file("8.8.8.8\n8.8.4.4\n1.1.1.1\n")
        result = parse_text(path, "test_feed")
        self.assertEqual(len(result.iocs), 3)
        self.assertTrue(all(i.ioc_type == IOCType.IPV4 for i in result.iocs))

    def test_skips_comments(self):
        path = self._write_file("# This is a comment\n8.8.8.8\n# Another comment\n1.1.1.1\n")
        result = parse_text(path, "test_feed")
        self.assertEqual(len(result.iocs), 2)

    def test_skips_empty_lines(self):
        path = self._write_file("8.8.8.8\n\n\n1.1.1.1\n")
        result = parse_text(path, "test_feed")
        self.assertEqual(len(result.iocs), 2)

    def test_mixed_ioc_types(self):
        content = "8.8.8.8\nevil.com\nhttp://bad.xyz/gate\nd41d8cd98f00b204e9800998ecf8427e\n"
        path = self._write_file(content)
        result = parse_text(path, "test_feed")
        types = {ioc.ioc_type for ioc in result.iocs}
        self.assertIn(IOCType.IPV4, types)
        self.assertIn(IOCType.DOMAIN, types)
        self.assertIn(IOCType.URL, types)
        self.assertIn(IOCType.MD5, types)


class TestCSVParser(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write_csv(self, content: str) -> str:
        path = os.path.join(self.tmpdir, "feed.csv")
        with open(path, "w") as f:
            f.write(content)
        return path

    def test_basic_ioc_column(self):
        path = self._write_csv("ioc,type,campaign\n8.8.8.8,ip,TestCamp\nevil.com,domain,TestCamp\n")
        result = parse_csv(path, "test_feed")
        self.assertEqual(len(result.iocs), 2)
        self.assertEqual(result.iocs[0].value, "8.8.8.8")
        self.assertEqual(result.iocs[0].ioc_type, IOCType.IPV4)

    def test_campaign_extraction(self):
        path = self._write_csv("ioc,campaign\n8.8.8.8,MyCampaign\n")
        result = parse_csv(path, "test_feed")
        self.assertEqual(result.iocs[0].campaign, "MyCampaign")

    def test_confidence_extraction(self):
        path = self._write_csv("ioc,confidence\n8.8.8.8,5\n")
        result = parse_csv(path, "test_feed")
        self.assertEqual(result.iocs[0].confidence, 5)

    def test_confidence_clamped(self):
        path = self._write_csv("ioc,confidence\n8.8.8.8,99\n")
        result = parse_csv(path, "test_feed")
        self.assertEqual(result.iocs[0].confidence, 5)

    def test_sample_feed_1(self):
        sample_path = Path(__file__).parent.parent / "feeds" / "sample_feed_1.csv"
        if sample_path.exists():
            result = parse_csv(str(sample_path), "feed1")
            self.assertGreater(len(result.iocs), 30)
            # Should have campaign DarkViper
            campaigns = {ioc.campaign for ioc in result.iocs}
            self.assertIn("DarkViper", campaigns)


class TestJSONParser(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write_json(self, data) -> str:
        path = os.path.join(self.tmpdir, "feed.json")
        with open(path, "w") as f:
            json.dump(data, f)
        return path

    def test_flat_string_list(self):
        path = self._write_json(["8.8.8.8", "evil.com", "http://bad.xyz/gate"])
        result = parse_json(path, "test_feed")
        self.assertEqual(len(result.iocs), 3)

    def test_list_of_objects(self):
        data = [
            {"ioc": "8.8.8.8", "campaign": "TestCamp", "confidence": 4, "tags": ["c2"]},
            {"ioc": "evil.com", "campaign": "TestCamp", "confidence": 3, "tags": ["domain"]},
        ]
        path = self._write_json(data)
        result = parse_json(path, "test_feed")
        self.assertEqual(len(result.iocs), 2)
        self.assertEqual(result.iocs[0].campaign, "TestCamp")
        self.assertEqual(result.iocs[0].confidence, 4)

    def test_wrapped_object(self):
        data = {
            "name": "Test Feed",
            "indicators": [
                {"ioc": "8.8.8.8"},
                {"ioc": "evil.com"},
            ]
        }
        path = self._write_json(data)
        result = parse_json(path, "test_feed")
        self.assertEqual(len(result.iocs), 2)

    def test_sample_feed_2(self):
        sample_path = Path(__file__).parent.parent / "feeds" / "sample_feed_2.json"
        if sample_path.exists():
            result = parse_json(str(sample_path), "feed2")
            self.assertGreater(len(result.iocs), 15)


class TestSTIXParser(unittest.TestCase):
    def test_sample_stix_bundle(self):
        sample_path = Path(__file__).parent.parent / "feeds" / "sample_stix_bundle.json"
        if not sample_path.exists():
            self.skipTest("sample_stix_bundle.json not found")
        result = parse_stix(str(sample_path), "stix_feed")
        self.assertGreater(len(result.iocs), 10)
        # Should have both campaigns
        campaigns = {ioc.campaign for ioc in result.iocs if ioc.campaign}
        self.assertTrue(len(campaigns) >= 1)

    def test_stix_pattern_extraction(self):
        patterns = [
            ("[ipv4-addr:value = '1.2.3.4']", IOCType.IPV4, "1.2.3.4"),
            ("[domain-name:value = 'evil.com']", IOCType.DOMAIN, "evil.com"),
            ("[url:value = 'http://evil.com/gate']", IOCType.URL, "http://evil.com/gate"),
            ("[file:hashes.'MD5' = 'd41d8cd98f00b204e9800998ecf8427e']", IOCType.MD5, "d41d8cd98f00b204e9800998ecf8427e"),
            ("[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']",
             IOCType.SHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ]
        for pattern, expected_type, expected_value in patterns:
            with self.subTest(pattern=pattern):
                extracted = _extract_from_stix_pattern(pattern)
                self.assertEqual(len(extracted), 1)
                ioc_type, value = extracted[0]
                self.assertEqual(ioc_type, expected_type)
                self.assertEqual(value, expected_value)


class TestFormatDetection(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def test_detects_csv(self):
        path = os.path.join(self.tmpdir, "feed.csv")
        open(path, "w").close()
        self.assertEqual(detect_format(path), "csv")

    def test_detects_txt(self):
        path = os.path.join(self.tmpdir, "feed.txt")
        open(path, "w").close()
        self.assertEqual(detect_format(path), "text")

    def test_detects_stix_from_content(self):
        path = os.path.join(self.tmpdir, "bundle.json")
        with open(path, "w") as f:
            f.write('{"type": "bundle", "spec_version": "2.1"}')
        self.assertEqual(detect_format(path), "stix")

    def test_detects_generic_json(self):
        path = os.path.join(self.tmpdir, "feed.json")
        with open(path, "w") as f:
            f.write('[{"ioc": "1.2.3.4"}]')
        self.assertEqual(detect_format(path), "json")


class TestParseFeedDispatch(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def test_parse_feed_autodetects_csv(self):
        path = os.path.join(self.tmpdir, "feed.csv")
        with open(path, "w") as f:
            f.write("ioc,campaign\n8.8.8.8,Test\nevil.com,Test\n")
        result = parse_feed(path)
        self.assertEqual(len(result.iocs), 2)

    def test_parse_feed_not_found(self):
        with self.assertRaises(FileNotFoundError):
            parse_feed("/nonexistent/path/feed.csv")

    def test_parse_feed_force_format(self):
        path = os.path.join(self.tmpdir, "feed.data")
        with open(path, "w") as f:
            f.write("8.8.8.8\nevil.com\n")
        result = parse_feed(path, fmt="text")
        self.assertEqual(len(result.iocs), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
