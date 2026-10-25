import unittest

from h1ops.deepscan import diff_scans
from h1ops.notify import Embed


def scan(hosts, endpoints):
    return {
        "hosts": [{"url": h, "status": s} for h, s in hosts],
        "bundles": {"endpoints": endpoints},
    }


class TestDiff(unittest.TestCase):
    def test_detects_added_host_and_endpoint(self):
        prev = scan([("https://a.test", 200)], ["/api/v1/a"])
        cur = scan([("https://a.test", 200), ("https://b.test", 200)], ["/api/v1/a", "/api/v1/b"])
        d = diff_scans(prev, cur)
        self.assertTrue(d["changed"])
        self.assertEqual(d["added_hosts"], ["https://b.test"])
        self.assertEqual(d["added_endpoints"], ["/api/v1/b"])

    def test_detects_status_drift(self):
        prev = scan([("https://a.test", 200)], [])
        cur = scan([("https://a.test", 403)], [])
        d = diff_scans(prev, cur)
        self.assertEqual(d["status_changes"], [{"host": "https://a.test", "before": 200, "after": 403}])
        self.assertTrue(d["changed"])

    def test_no_change(self):
        prev = scan([("https://a.test", 200)], ["/x"])
        self.assertFalse(diff_scans(prev, prev)["changed"])

    def test_handles_count_only_bundles(self):
        prev = {"hosts": [], "bundles": {"endpoints": 12}}
        cur = {"hosts": [], "bundles": {"endpoints": 14}}
        d = diff_scans(prev, cur)
        self.assertEqual(d["added_endpoints"], [])
        self.assertFalse(d["changed"])


class TestEmbed(unittest.TestCase):
    def test_embed_shape_and_truncation(self):
        e = Embed(title="t" * 400, description="d" * 5000)
        e.add("k", "v" * 2000)
        payload = e.as_dict()
        self.assertEqual(len(payload["title"]), 256)
        self.assertEqual(len(payload["description"]), 4000)
        self.assertEqual(len(payload["fields"][0]["value"]), 1024)

    def test_field_cap(self):
        e = Embed(title="t")
        for i in range(40):
            e.add("f%d" % i, "v")
        self.assertEqual(len(e.as_dict()["fields"]), 25)


if __name__ == "__main__":
    unittest.main()
