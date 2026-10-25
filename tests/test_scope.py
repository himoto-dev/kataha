import unittest

from h1ops.scopecheck import check

SCOPES = {
    "bookingcom": [
        {"identifier": "admin.booking.com", "type": "URL", "bounty": True},
        {"identifier": "*.booking.com", "type": "WILDCARD", "bounty": True},
    ],
    "vimeo": [
        {"identifier": "vimeo.com", "type": "URL", "bounty": True},
        {"identifier": "*.vimeo.com", "type": "WILDCARD", "bounty": True},
    ],
    "other": [
        {"identifier": "*.notvimeo.com", "type": "WILDCARD", "bounty": True},
    ],
}


class TestScopeCheck(unittest.TestCase):
    def test_exact_match_wins(self):
        v = check("admin.booking.com", SCOPES, prefer_handle="bookingcom")
        self.assertTrue(v.covered)
        self.assertEqual(v.rule, "admin.booking.com")

    def test_wildcard_matches_subdomain(self):
        v = check("deep.sub.vimeo.com", SCOPES, prefer_handle="vimeo")
        self.assertTrue(v.covered)
        self.assertEqual(v.rule, "*.vimeo.com")

    def test_apex_is_covered_by_wildcard(self):
        v = check("vimeo.com", SCOPES, prefer_handle="vimeo")
        self.assertTrue(v.covered)

    def test_out_of_scope_host_is_rejected(self):
        v = check("evil.example.org", SCOPES)
        self.assertFalse(v.covered)
        self.assertEqual(v.reason, "no matching scope")

    def test_suffix_confusion_is_rejected(self):
        # notvimeo.com must not be treated as part of vimeo.com
        v = check("x.notvimeo.com", SCOPES, prefer_handle="vimeo")
        self.assertTrue(v.covered)
        self.assertEqual(v.handle, "other")

    def test_preferred_handle_is_searched_first(self):
        v = check("admin.booking.com", SCOPES, prefer_handle="vimeo")
        self.assertEqual(v.handle, "bookingcom")


if __name__ == "__main__":
    unittest.main()
