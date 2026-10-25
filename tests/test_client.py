import base64
import json
import unittest
import urllib.error
import urllib.request

from h1ops.client import H1AuthError, H1Client, H1RateLimited, Transport


def make_transport(responses):
    calls = []

    def opener(request, timeout):
        calls.append({
            "url": request.full_url,
            "method": request.get_method(),
            "auth": request.get_header("Authorization"),
            "body": request.data,
        })
        status, payload = responses.pop(0)
        return status, {}, json.dumps(payload).encode("utf-8")

    transport = Transport(opener=opener)
    return transport, calls


class TestClient(unittest.TestCase):
    def test_auth_header_and_pagination(self):
        page1 = {"data": [{"id": str(i)} for i in range(3)]}
        transport, calls = make_transport([(200, page1), (200, {"data": []})])
        client = H1Client("user", "token", transport=transport, rate=1000, burst=100)
        items = list(client.paginate("/hackers/programs", page_size=3))
        self.assertEqual(len(items), 3)
        self.assertEqual(len(calls), 2)
        expected = "Basic " + base64.b64encode(b"user:token").decode()
        self.assertEqual(calls[0]["auth"], expected)
        self.assertIn("page%5Bsize%5D=3", calls[0]["url"])

    def test_dry_run_never_calls_transport(self):
        transport, calls = make_transport([])
        client = H1Client("user", "token", transport=transport, dry_run=True)
        resp = client.create_report_intent({"title": "x"})
        self.assertEqual(len(calls), 0)
        self.assertTrue(resp.get("dry_run"))

    def test_auth_error_surfaces(self):
        transport, _ = make_transport([(401, {"errors": [{"title": "bad token"}]})])
        client = H1Client("user", "token", transport=transport, rate=1000)
        with self.assertRaises(H1AuthError):
            client.me()

    def test_retries_then_raises_on_429(self):
        transport, calls = make_transport([(429, {}), (429, {}), (429, {})])
        client = H1Client("user", "token", transport=transport, rate=1000, retry=None)
        client.retry.attempts = 3
        client.retry.base_delay = 0.0
        with self.assertRaises(H1RateLimited):
            client.me()
        self.assertEqual(len(calls), 3)

    def test_requires_credentials(self):
        with self.assertRaises(H1AuthError):
            H1Client("", "")


if __name__ == "__main__":
    unittest.main()
