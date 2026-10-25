"""HackerOne Hacker API client. Standard library only, no third-party deps."""

from __future__ import annotations

import base64
import json
import logging
import random
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

LOG = logging.getLogger("h1ops.client")

USER_AGENT = "h1ops/0.1 (+internal operations toolkit)"


class H1Error(Exception):
    """Base error for API failures."""


class H1AuthError(H1Error):
    """401/403: credentials rejected or scope insufficient."""


class H1NotFound(H1Error):
    """404: the object does not exist or is not visible to this account."""


class H1RateLimited(H1Error):
    """429 after the retry budget was exhausted."""


class H1Conflict(H1Error):
    """409: duplicate or state conflict."""


@dataclass
class RetryPolicy:
    attempts: int = 4
    base_delay: float = 1.0
    max_delay: float = 30.0
    retry_status: tuple[int, ...] = (429, 500, 502, 503, 504)


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: Any
    url: str

    @property
    def data(self) -> Any:
        """Resource payload. Detail endpoints return the object unwrapped."""
        if isinstance(self.body, dict):
            if "data" in self.body:
                return self.body.get("data")
            if "attributes" in self.body or "type" in self.body:
                return self.body
        return None

    def items(self) -> list[dict]:
        data = self.data
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return [data]
        return []


class TokenBucket:
    """Thread-safe token bucket used as a client-side ceiling."""

    def __init__(self, rate: float, burst: int) -> None:
        self.rate = max(rate, 0.01)
        self.capacity = max(float(burst), 1.0)
        self._tokens = self.capacity
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    def take(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self._updated
                self._updated = now
                self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                deficit = (1.0 - self._tokens) / self.rate
            time.sleep(deficit)


@dataclass
class Transport:
    """Injectable HTTP layer, so tests never touch the network."""

    timeout: float = 30.0
    opener: Callable[[urllib.request.Request, float], Any] | None = None
    calls: list[dict] = field(default_factory=list)

    def send(self, request: urllib.request.Request) -> tuple[int, dict[str, str], bytes]:
        if self.opener is not None:
            status, headers, payload = self.opener(request, self.timeout)
            return status, headers, payload
        with urllib.request.urlopen(request, timeout=self.timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()


class H1Client:
    """Thin, rate-limited, retrying client for the HackerOne Hacker API."""

    def __init__(
        self,
        username: str,
        token: str,
        *,
        base_url: str = "https://api.hackerone.com/v1",
        rate: float = 2.0,
        burst: int = 4,
        retry: RetryPolicy | None = None,
        timeout: float = 30.0,
        dry_run: bool = True,
        transport: Transport | None = None,
    ) -> None:
        if not username or not token:
            raise H1AuthError("username and token are required")
        self.base_url = base_url.rstrip("/")
        self._auth = base64.b64encode(f"{username}:{token}".encode("utf-8")).decode("ascii")
        self._bucket = TokenBucket(rate, burst)
        self.retry = retry or RetryPolicy()
        self.timeout = timeout
        self.dry_run = dry_run
        self.transport = transport or Transport(timeout=timeout)
        self._lock = threading.Lock()
        self.calls = 0

    # ---------------------------------------------------------------- transport

    def _build_url(self, path: str, params: dict[str, Any] | None) -> str:
        if path.startswith("http"):
            url = path
        else:
            url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            clean = {k: v for k, v in params.items() if v is not None}
            if clean:
                url = f"{url}?{urllib.parse.urlencode(clean)}"
        return url

    def _raw(self, method: str, url: str, body: bytes | None, headers: dict[str, str]) -> Response:
        delay = self.retry.base_delay
        last: Exception | None = None
        for attempt in range(1, self.retry.attempts + 1):
            self._bucket.take()
            req = urllib.request.Request(url, data=body, method=method)
            req.add_header("Authorization", f"Basic {self._auth}")
            req.add_header("Accept", "application/json")
            req.add_header("User-Agent", USER_AGENT)
            for key, value in headers.items():
                req.add_header(key, value)
            try:
                with self._lock:
                    self.calls += 1
                status, resp_headers, payload = self.transport.send(req)
            except urllib.error.HTTPError as exc:
                status = exc.code
                resp_headers = dict(exc.headers.items()) if exc.headers else {}
                payload = exc.read()
            except urllib.error.URLError as exc:
                last = exc
                if attempt == self.retry.attempts:
                    raise H1Error(f"network failure for {url}: {exc.reason}") from exc
                time.sleep(delay + random.uniform(0, 0.25))
                delay = min(delay * 2, self.retry.max_delay)
                continue

            parsed = _parse_body(payload)
            if status in self.retry.retry_status:
                last = H1RateLimited(f"HTTP {status} for {url}")
                wait = _retry_after(resp_headers, delay)
                LOG.warning("HTTP %s on %s, retry %d/%d in %.1fs", status, url, attempt, self.retry.attempts, wait)
                if attempt == self.retry.attempts:
                    raise H1RateLimited(f"HTTP {status} after {attempt} attempts: {url}")
                time.sleep(wait)
                delay = min(delay * 2, self.retry.max_delay)
                continue
            if status == 401 or status == 403:
                raise H1AuthError(f"HTTP {status} for {url}: {_message(parsed)}")
            if status == 404:
                raise H1NotFound(f"HTTP 404 for {url}")
            if status == 409:
                raise H1Conflict(f"HTTP 409 for {url}: {_message(parsed)}")
            if status >= 400:
                raise H1Error(f"HTTP {status} for {url}: {_message(parsed)}")
            return Response(status=status, headers=resp_headers, body=parsed, url=url)
        raise H1Error(f"exhausted retries for {url}: {last}")

    # ------------------------------------------------------------------ public

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        raw: bytes | None = None,
        mutating: bool = False,
    ) -> Response:
        url = self._build_url(path, params)
        hdrs = dict(headers or {})
        payload = raw
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if mutating and self.dry_run:
            LOG.info("dry-run: %s %s (not sent)", method, url)
            return Response(status=0, headers={}, body={"dry_run": True, "method": method, "url": url, "body": body}, url=url)
        return self._raw(method, url, payload, hdrs)

    def get(self, path: str, **params: Any) -> Response:
        return self.request("GET", path, params=params)

    def paginate(self, path: str, *, page_size: int = 100, max_pages: int = 100, **params: Any) -> Iterator[dict]:
        page = 1
        while page <= max_pages:
            query = dict(params)
            query["page[size]"] = page_size
            query["page[number]"] = page
            resp = self.request("GET", path, params=query)
            items = resp.items()
            for item in items:
                yield item
            if len(items) < page_size:
                return
            page += 1

    # ------------------------------------------------------------- hacker API

    def me(self) -> dict:
        return self.request("GET", "/hackers/me").data or {}

    def programs(self, **params: Any) -> Iterator[dict]:
        return self.paginate("/hackers/programs", **params)

    def program(self, handle: str) -> dict:
        return self.request("GET", f"/hackers/programs/{handle}").data or {}

    def structured_scopes(self, handle: str) -> Iterator[dict]:
        return self.paginate(f"/hackers/programs/{handle}/structured_scopes")

    def scope_exclusions(self, handle: str) -> Iterator[dict]:
        return self.paginate(f"/hackers/programs/{handle}/scope_exclusions")

    def weaknesses(self, handle: str) -> Iterator[dict]:
        return self.paginate(f"/hackers/programs/{handle}/weaknesses")

    def hacktivity(self, query: str, *, sort: str = "-latest_disclosable_activity_at", page_size: int = 25, pages: int = 3) -> list[dict]:
        out: list[dict] = []
        for page in range(1, pages + 1):
            resp = self.request(
                "GET",
                "/hackers/hacktivity",
                params={"queryString": query, "sort": sort, "page[size]": page_size, "page[number]": page},
            )
            items = resp.items()
            out.extend(items)
            if len(items) < page_size:
                break
        return out

    def my_reports(self, **params: Any) -> Iterator[dict]:
        return self.paginate("/hackers/me/reports", **params)

    def report(self, report_id: str) -> dict:
        return self.request("GET", f"/hackers/reports/{report_id}").data or {}

    def earnings(self) -> dict:
        return self.request("GET", "/hackers/me/earnings").data or {}

    def payouts(self) -> dict:
        return self.request("GET", "/hackers/me/payouts").data or {}

    # -------------------------------------------------------- submission flow

    def create_report(self, attributes: dict) -> dict:
        body = {"data": {"type": "report", "attributes": attributes}}
        resp = self.request("POST", "/hackers/reports", body=body, mutating=True)
        return resp.body if isinstance(resp.body, dict) else {}

    def create_report_intent(self, attributes: dict) -> dict:
        body = {"data": {"type": "report_intent", "attributes": attributes}}
        resp = self.request("POST", "/hackers/report_intents", body=body, mutating=True)
        return resp.body if isinstance(resp.body, dict) else {}

    def get_report_intent(self, intent_id: str) -> dict:
        return self.request("GET", f"/hackers/report_intents/{intent_id}").data or {}

    def update_report_intent(self, intent_id: str, attributes: dict) -> dict:
        body = {"data": {"type": "report_intent", "attributes": attributes}}
        resp = self.request("PATCH", f"/hackers/report_intents/{intent_id}", body=body, mutating=True)
        return resp.body if isinstance(resp.body, dict) else {}

    def submit_report_intent(self, intent_id: str) -> dict:
        resp = self.request("POST", f"/hackers/report_intents/{intent_id}/submit", mutating=True)
        return resp.body if isinstance(resp.body, dict) else {}

    def upload_intent_attachment(self, intent_id: str, path: str, *, field_name: str = "attachment") -> dict:
        boundary = f"----h1ops{random.randrange(10**12):012d}"
        filename = path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        with open(path, "rb") as fh:
            blob = fh.read()
        head = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
        tail = f"\r\n--{boundary}--\r\n".encode("utf-8")
        resp = self.request(
            "POST",
            f"/hackers/report_intents/{intent_id}/attachments",
            raw=head + blob + tail,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            mutating=True,
        )
        return resp.body if isinstance(resp.body, dict) else {}


def _parse_body(payload: bytes) -> Any:
    if not payload:
        return None
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"raw": payload[:2000].decode("utf-8", "replace")}


def _message(parsed: Any) -> str:
    if isinstance(parsed, dict):
        errors = parsed.get("errors")
        if isinstance(errors, list) and errors:
            first = errors[0]
            if isinstance(first, dict):
                return str(first.get("title") or first.get("detail") or first)
            return str(first)
        return str(parsed.get("error") or parsed.get("message") or parsed)[:400]
    return str(parsed)[:400]


def _retry_after(headers: dict[str, str], fallback: float) -> float:
    for key, value in headers.items():
        if key.lower() == "retry-after":
            try:
                return min(float(value), 120.0)
            except ValueError:
                return fallback
    return fallback
