import tempfile
import unittest
from pathlib import Path

from h1ops.dedupe import corpus_query, keywords
from h1ops.report import build_draft, render_markdown, save_draft
from h1ops.store import Store, fingerprint


class TestReport(unittest.TestCase):
    def _draft(self, steps=None):
        return build_draft(
            handle="example",
            title="IDOR in invoice API exposes other tenants",
            summary="The invoice endpoint trusts a client-supplied id.",
            asset="https://api.example.test/v1/invoices",
            steps=steps or ["Log in as tenant A", "Request /v1/invoices/42", "Observe tenant B data"],
            poc="GET /v1/invoices/42 HTTP/1.1\nHost: api.example.test",
            impact="Any authenticated user reads other tenants invoices.",
            remediation="Authorize the invoice against the session tenant.",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        )

    def test_severity_is_computed(self):
        draft = self._draft()
        self.assertEqual(draft.severity, "medium")
        self.assertAlmostEqual(draft.cvss_score, 6.5, places=1)

    def test_warns_on_thin_steps(self):
        draft = self._draft(steps=["Only one step"])
        self.assertTrue(any("reproduction steps" in w for w in draft.warnings))

    def test_attributes_shape(self):
        # The report_intents endpoint takes "description". Sending
        # "vulnerability_information" is rejected with
        # {"title":"Invalid Parameter","detail":"The parameter 'description' is invalid."},
        # so this asserts the field the API actually accepts.
        attrs = self._draft().attributes()
        self.assertEqual(attrs["team_handle"], "example")
        self.assertIn("description", attrs)
        self.assertNotIn("vulnerability_information", attrs)
        self.assertIn("impact", attrs)

    def test_markdown_render(self):
        text = render_markdown(self._draft())
        self.assertIn("# IDOR", text)
        self.assertIn("## Steps to reproduce", text)

    def test_store_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "t.db")
            draft = self._draft()
            finding_id = save_draft(store, draft, asset="https://api.example.test/v1/invoices", vuln_class="idor")
            self.assertGreater(finding_id, 0)
            row = store.draft(finding_id)
            self.assertIsNotNone(row)
            self.assertEqual(store.submissions_today("example"), 0)
            store.close()


class TestDedupe(unittest.TestCase):
    def test_keywords_drop_stopwords(self):
        self.assertNotIn("the", keywords("the IDOR in the invoice endpoint"))
        self.assertIn("invoice", keywords("the IDOR in the invoice endpoint"))

    def test_corpus_query_shape(self):
        q = corpus_query("example")
        self.assertEqual(q, "team:example AND disclosed:true")
        self.assertIn("severity_rating:high", corpus_query("example", severity="high"))

    def test_fingerprint_is_stable(self):
        a = fingerprint("example", "https://a.test/x/", "idor", "id")
        b = fingerprint("example", "https://a.test/x", "IDOR", "id")
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
