"""
Regression tests for safe OpenIOC XML parsing (XXE / entity expansion).
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from threatintel.ioc_parser import parse_feed
from threatintel.ioc_types import IOCType


class TestOpenIOCSecurity(unittest.TestCase):
    def _write(self, directory, name, content):
        path = Path(directory) / name
        path.write_text(content, encoding="utf-8")
        return str(path)

    def test_external_entity_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret = Path(tmp) / "secret.txt"
            secret.write_text("TOPSECRET_MARKER", encoding="utf-8")
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE ioc [<!ENTITY xxe SYSTEM "file://' + str(secret) + '">]>\n'
                '<ioc><IndicatorItem>'
                '<Context document="network/dns_name" search="dns.create"></Context>'
                '<Content type="domain">&xxe;</Content>'
                '</IndicatorItem></ioc>'
            )
            path = self._write(tmp, "xxe.ioc", xml)
            with self.assertRaises(ValueError) as ctx:
                parse_feed(path, fmt="openioc")
            self.assertNotIn("TOPSECRET_MARKER", str(ctx.exception))

    def test_billion_laughs_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<!DOCTYPE lolz ['
                '<!ENTITY lol "lol">'
                '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
                '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">'
                ']>'
                '<lolz>&lol3;</lolz>'
            )
            path = self._write(tmp, "billion.ioc", xml)
            with self.assertRaises(ValueError):
                parse_feed(path, fmt="openioc")

    def test_valid_openioc_still_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<ioc><IndicatorItem>'
                '<Context document="network/dns_name" search="dns.create"></Context>'
                '<Content type="domain">evil.example.com</Content>'
                '</IndicatorItem></ioc>'
            )
            path = self._write(tmp, "valid.ioc", xml)
            result = parse_feed(path, fmt="openioc")
            self.assertEqual(len(result), 1)
            self.assertEqual(result.iocs[0].value, "evil.example.com")
            self.assertEqual(result.iocs[0].ioc_type, IOCType.DOMAIN)


if __name__ == "__main__":
    unittest.main()