import unittest

from h1ops.apiverify import is_spa_fallback, is_third_party
from h1ops.globalscan import classify
from h1ops.deepscan import HostProfile


class TestThirdParty(unittest.TestCase):
    def test_known_saas(self):
        for h in ("logitech.zendesk.com", "cdn.jsdelivr.net", "www.googletagmanager.com",
                  "assets.sfmc-content.com", "exodus.atlassian.net"):
            self.assertTrue(is_third_party(h), h)

    def test_program_owned(self):
        for h in ("www.pixiv.net", "create.fortnite.com", "api.paybox.sh", "cms-int.nba.com"):
            self.assertFalse(is_third_party(h), h)


class TestSpaFallback(unittest.TestCase):
    def test_html_shell_detected(self):
        self.assertTrue(is_spa_fallback("<!DOCTYPE html><html><body>You need to enable JavaScript", "text/html"))

    def test_json_not_flagged(self):
        self.assertFalse(is_spa_fallback('{"ok":true}', "application/json"))

    def test_html_without_shell_markers(self):
        self.assertFalse(is_spa_fallback("<html><body>real content here</body></html>", "text/html"))


class TestClassify(unittest.TestCase):
    def _p(self, **kw):
        p = HostProfile(url="https://x.test")
        p.status = 200
        for k, v in kw.items():
            setattr(p, k, v)
        return p

    def test_password_field_flags_auth(self):
        flags = classify(self._p(password_inputs=1, form_actions=["/login"]))
        self.assertIn("auth-form", [f.reason for f in flags])

    def test_search_box_is_not_a_flag(self):
        flags = classify(self._p(forms=1, inputs=9))
        self.assertEqual(flags, [])

    def test_api_paths_are_unverified(self):
        flags = classify(self._p(api_paths=["/api/v1/x"]))
        self.assertEqual([f.reason for f in flags], ["api-paths-unverified"])

    def test_nonprod_host(self):
        p = self._p()
        p.final_url = "https://app-qa.test/"
        flags = classify(p)
        self.assertIn("nonprod-host", [f.reason for f in flags])


if __name__ == "__main__":
    unittest.main()
