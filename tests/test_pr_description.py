"""The PR description check used by .github/workflows/pr-description.yml."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, ".github", "scripts"))

from check_pr_description import check  # noqa: E402

with open(os.path.join(ROOT, ".github", "pull_request_template.md")) as f:
    TEMPLATE = f.read()

GOOD = """## Summary
Add IBAN detection with a mod-97 checksum.

## Why
Customer bank details in European documents were not being caught.

## Testing
New unit tests for valid and invalid IBANs; full suite passes.
"""


class PRDescriptionTests(unittest.TestCase):
    def test_good(self):
        self.assertEqual(check("Detect IBANs in documents", GOOD), [])

    def test_template_comments_kept_are_fine(self):
        body = TEMPLATE.replace("<!-- What does this PR change? 1-3 sentences or a few bullets. -->",
                                "<!-- note -->\nAdd IBAN detection with a mod-97 checksum.")
        body = body.replace("<!-- What problem does it solve, or what does it make possible? -->",
                            "European bank details were missed.")
        body = body.replace("<!-- How did you test it? New or updated tests, and manual checks with an agent if relevant. -->",
                            "Unit tests added; suite passes.")
        self.assertEqual(check("Detect IBANs in documents", body), [])

    def test_empty_or_untouched_template(self):
        self.assertIn("empty", check("Detect IBANs in documents", "")[0])
        errors = check("Detect IBANs in documents", TEMPLATE)
        self.assertTrue(any('"## Summary" is empty' in e for e in errors))
        self.assertTrue(any("too short" in e for e in errors))

    def test_missing_and_empty_sections(self):
        body = GOOD.replace("## Why\nCustomer bank details in European documents were not being caught.\n", "")
        self.assertTrue(any('"## Why"' in e for e in check("Detect IBANs in documents", body)))
        body = GOOD.replace("New unit tests for valid and invalid IBANs; full suite passes.", "-")
        self.assertTrue(any('"## Testing" is empty' in e for e in check("Detect IBANs in documents", body)))

    def test_too_long(self):
        body = GOOD + "\n" + ("More detail. " * 200)
        self.assertTrue(any("too long" in e for e in check("Detect IBANs in documents", body)))

    def test_titles(self):
        self.assertTrue(check("fix", GOOD))
        self.assertTrue(check("WIP: detect IBANs", GOOD))
        self.assertTrue(check("x" * 80, GOOD))


if __name__ == "__main__":
    unittest.main()
