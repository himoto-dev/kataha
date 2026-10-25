import tempfile
import unittest
from pathlib import Path

from h1ops.reportgen import generate
from h1ops.store import Store


class TestReportgen(unittest.TestCase):
    def test_groups_by_program_and_orders_by_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "t.db")
            store.add_finding("pixiv", "low item", "https://a.test", "misconfig", severity="low", detail="d")
            store.add_finding("pixiv", "high item", "https://b.test", "authz", severity="high", detail="d")
            store.add_finding("playstation", "info item", "https://c.test", "recon", severity="info", detail="d")

            bundle = generate(store, Path(tmp) / "out.md")
            text = bundle.path.read_text(encoding="utf-8")

            self.assertEqual(bundle.findings, 3)
            self.assertEqual(bundle.by_program, {"pixiv": 2, "playstation": 1})
            self.assertIn("## pixiv", text)
            self.assertIn("## PlayStation", text)
            # high must appear before low within the pixiv section
            self.assertLess(text.index("high item"), text.index("low item"))
            store.close()

    def test_empty_store_still_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "e.db")
            bundle = generate(store, Path(tmp) / "out.md")
            self.assertTrue(bundle.path.exists())
            self.assertEqual(bundle.findings, 0)
            store.close()


if __name__ == "__main__":
    unittest.main()
