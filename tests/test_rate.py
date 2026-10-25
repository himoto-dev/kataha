import unittest

from h1ops.globalscan import effective_rate


class TestRateCap(unittest.TestCase):
    def test_nba_is_capped_at_policy_limit(self):
        self.assertEqual(effective_rate("nba-public", 14.0), 3.0)

    def test_nba_lower_request_is_kept(self):
        self.assertEqual(effective_rate("nba-public", 1.5), 1.5)

    def test_unknown_program_uses_global_cap(self):
        self.assertEqual(effective_rate("vimeo", 50.0), 10.0)

    def test_unknown_program_low_request_kept(self):
        self.assertEqual(effective_rate("vimeo", 2.0), 2.0)


if __name__ == "__main__":
    unittest.main()
