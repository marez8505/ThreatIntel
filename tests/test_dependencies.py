"""
Regression tests for dependency floors that correspond to known fixes.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent


class TestDependencyFloors(unittest.TestCase):
    def requirements(self):
        return (ROOT / "requirements.txt").read_text(encoding="utf-8")

    def test_jinja2_floor_is_at_least_3_1_6(self):
        match = re.search(r"jinja2\s*>=\s*([0-9]+(?:\.[0-9]+)+)", self.requirements())
        self.assertIsNotNone(match, "jinja2 floor not found in requirements.txt")
        parts = tuple(int(part) for part in match.group(1).split("."))
        self.assertGreaterEqual(parts, (3, 1, 6))

    def test_defusedxml_is_declared(self):
        self.assertIsNotNone(
            re.search(r"defusedxml\s*>=\s*[0-9]+(?:\.[0-9]+)+", self.requirements()),
            "defusedxml floor not found in requirements.txt",
        )


if __name__ == "__main__":
    unittest.main()