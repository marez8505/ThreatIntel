"""
Regression tests for HTML report escaping of untrusted IOC data.
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from threatintel.ioc_types import IOC, IOCType
from threatintel.report_generator import ReportGenerator


class TestReportGeneratorEscaping(unittest.TestCase):
    def test_untrusted_ioc_values_are_html_escaped(self):
        payload = "<script>alert('XSS_12345')</script>"
        campaign = "camp<script>alert(2)</script>"
        ioc = IOC(
            value=payload,
            ioc_type=IOCType.DOMAIN,
            feed_sources=["feed1"],
            campaign=campaign,
        )
        stats = {
            "total": 1,
            "active": 1,
            "expired": 0,
            "feeds_ingested": 1,
            "multi_feed_iocs": 0,
            "avg_reputation_score": 0,
        }
        with tempfile.TemporaryDirectory() as tmp:
            out = ReportGenerator().generate_html(
                [ioc], [], stats, output_dir=tmp, filename="report.html"
            )
            html = Path(out).read_text(encoding="utf-8")

        self.assertNotIn(payload, html)
        self.assertNotIn(campaign, html)
        self.assertIn("&lt;script&gt;", html)

    def test_normal_values_are_not_over_escaped(self):
        ioc = IOC(
            value="good.example.com",
            ioc_type=IOCType.DOMAIN,
            feed_sources=["feed1"],
            campaign="benign-campaign",
        )
        stats = {
            "total": 1,
            "active": 1,
            "expired": 0,
            "feeds_ingested": 1,
            "multi_feed_iocs": 0,
            "avg_reputation_score": 0,
        }
        with tempfile.TemporaryDirectory() as tmp:
            out = ReportGenerator().generate_html(
                [ioc], [], stats, output_dir=tmp, filename="report.html"
            )
            html = Path(out).read_text(encoding="utf-8")

        self.assertIn("good.example.com", html)
        self.assertIn("benign-campaign", html)


if __name__ == "__main__":
    unittest.main()