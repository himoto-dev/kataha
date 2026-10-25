import unittest

from h1ops.policycheck import analyse, blocking_classes

NBA_LIKE = """
## In-Scope Vulnerabilities
- Broken Access Control
- Remote Code Execution (RCE)
- Vulnerable and Outdated Components
- Security Misconfiguration

## Out of Scope Vulnerabilities
- Denial of Service (DoS)
- Verbose error messages without proof of exploitability
- Banner Grabbing
- Absence of SPF/DMARC records

## Rules of Engagement
- Traffic requests must not exceed 3 requests per second
"""

VIMEO_LIKE = """
## Qualifying vulnerabilities (in-scope)
- Remote code execution

## Non-qualifying vulnerabilities (out-of-scope)
- Clickjacking
- Subdomain takeover
- Open redirect
- User enumeration
"""


class TestPolicyAnalyse(unittest.TestCase):
    def test_extracts_rate_limit(self):
        s = analyse("x", NBA_LIKE)
        self.assertEqual(s.rate_limit, "3 req/sec")

    def test_extracts_out_of_scope_classes(self):
        s = analyse("x", NBA_LIKE)
        self.assertIn("verbose-errors", s.out_of_scope_classes)
        self.assertIn("banner-grabbing", s.out_of_scope_classes)
        self.assertIn("spf-dmarc", s.out_of_scope_classes)

    def test_alternate_heading_wording(self):
        s = analyse("x", VIMEO_LIKE)
        self.assertIn("clickjacking", s.out_of_scope_classes)
        self.assertIn("subdomain-takeover", s.out_of_scope_classes)
        self.assertIn("user-enum", s.out_of_scope_classes)

    def test_blocking_classes_reports_overlap(self):
        s = analyse("x", VIMEO_LIKE)
        blocked = blocking_classes(s, ["subdomain-takeover", "rce", "open-redirect"])
        self.assertEqual(sorted(blocked), ["open-redirect", "subdomain-takeover"])

    def test_empty_policy_is_safe(self):
        s = analyse("x", "")
        self.assertEqual(s.out_of_scope_classes, [])
        self.assertTrue(s.notes)


if __name__ == "__main__":
    unittest.main()
