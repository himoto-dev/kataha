"""Disposable mailbox client (mail.tm compatible API, with mail.gw fallback).

Both providers share the same REST contract. Their account backend returns 5xx
intermittently, so every call retries with backoff and the client can walk to
the next provider.
"""

from __future__ import annotations

import json
import secrets
import string
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Iterable

UA = "h1ops/0.1"
PROVIDERS: dict[str, str] = {
    "mail.tm": "https://api.mail.tm",
    "mail.gw": "https://api.mail.gw",
}
DEFAULT_PROVIDER = "mail.tm"


class MailError(Exception):
    pass


@dataclass
class Account:
    address: str
    password: str
    account_id: str = ""
    token: str = ""
    provider: str = DEFAULT_PROVIDER

    def as_dict(self) -> dict:
        return {
            "address": self.address,
            "account_id": self.account_id,
            "provider": self.provider,
        }


@dataclass
class Message:
    id: str
    subject: str
    from_addr: str
    intro: str
    text: str = ""
    html: str = ""
    created_at: str = ""

    @property
    def body(self) -> str:
        return self.text or self.html


def random_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


class MailTM:
    def __init__(
        self,
        *,
        provider: str = DEFAULT_PROVIDER,
        allow_fallback: bool = True,
        retries: int = 3,
        backoff: float = 2.0,
        timeout: float = 25.0,
    ) -> None:
        if provider not in PROVIDERS:
            raise MailError("unknown provider; known: " + ", ".join(PROVIDERS))
        self.provider = provider
        self.allow_fallback = allow_fallback
        self.retries = retries
        self.backoff = backoff
        self.timeout = timeout
        self.root = PROVIDERS[provider]
        self._domain_cache: list[str] = []

    def _call(self, method: str, path: str, *, body: dict | None = None, token: str = "", root: str | None = None):
        url = (root or self.root) + path
        data = json.dumps(body).encode() if body is not None else None
        last: Exception | None = None
        delay = self.backoff
        for attempt in range(1, self.retries + 1):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Accept", "application/json")
            req.add_header("User-Agent", UA)
            if data:
                req.add_header("Content-Type", "application/json")
            if token:
                req.add_header("Authorization", "Bearer " + token)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as exc:
                raw = ""
                try:
                    raw = exc.read().decode("utf-8", "replace")
                except Exception:  # noqa: BLE001
                    pass
                if exc.code >= 500 and attempt < self.retries:
                    last = MailError("HTTP %d %s %s" % (exc.code, method, path))
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise MailError("HTTP %d %s %s: %s" % (exc.code, method, path, raw[:200])) from exc
            except urllib.error.URLError as exc:
                last = MailError("network failure %s %s: %s" % (method, path, exc.reason))
                if attempt < self.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise last from exc
        raise last or MailError("request failed")

    def _candidates(self) -> list[str]:
        order = [self.provider] + [p for p in PROVIDERS if p != self.provider]
        return order if self.allow_fallback else [self.provider]

    def domains(self) -> list[str]:
        errors: list[str] = []
        for name in self._candidates():
            try:
                body = self._call("GET", "/domains", root=PROVIDERS[name])
                members = body.get("hydra:member") or body.get("member") or []
                found = [m["domain"] for m in members if m.get("isActive", True)]
                if found:
                    self.provider = name
                    self.root = PROVIDERS[name]
                    self._domain_cache = found
                    return found
                errors.append(name + ": empty domain list")
            except MailError as exc:
                errors.append(str(exc))
        if self._domain_cache:
            return self._domain_cache
        raise MailError("no provider available: " + " | ".join(errors))

    def _first_domain(self, root: str) -> str:
        body = self._call("GET", "/domains", root=root)
        members = body.get("hydra:member") or body.get("member") or []
        for m in members:
            if m.get("isActive", True):
                return str(m["domain"])
        raise MailError("no active domain")

    def create_account(self, address: str | None = None, password: str | None = None) -> Account:
        errors: list[str] = []
        for name in self._candidates():
            root = PROVIDERS[name]
            try:
                domain = self._first_domain(root)
                local = address or ("h1" + secrets.token_hex(5))
                pwd = password or random_password()
                full = local if "@" in local else local + "@" + domain
                body = self._call("POST", "/accounts", body={"address": full, "password": pwd}, root=root)
                acct = Account(address=full, password=pwd, account_id=str(body.get("id", "")), provider=name)
                acct.token = str(
                    self._call("POST", "/token", body={"address": full, "password": pwd}, root=root).get("token", "")
                )
                self.provider = name
                self.root = root
                return acct
            except MailError as exc:
                errors.append(name + ": " + str(exc))
        raise MailError("account creation failed on every provider: " + " | ".join(errors))

    def login(self, address: str, password: str) -> str:
        return str(self._call("POST", "/token", body={"address": address, "password": password}).get("token", ""))

    def messages(self, token: str) -> list[dict]:
        body = self._call("GET", "/messages", token=token)
        return body.get("hydra:member") or body.get("member") or []

    def message(self, token: str, message_id: str) -> Message:
        body = self._call("GET", "/messages/" + message_id, token=token)
        sender = body.get("from") or {}
        return Message(
            id=str(body.get("id", message_id)),
            subject=str(body.get("subject", "")),
            from_addr=str(sender.get("address", "")),
            intro=str(body.get("intro", "")),
            text=str(body.get("text", "") or ""),
            html=_flatten(body.get("html") or []),
            created_at=str(body.get("createdAt", "")),
        )

    def wait_for(
        self,
        token: str,
        predicate: Callable[[Message], bool],
        *,
        timeout: float = 240.0,
        interval: float = 5.0,
        seen: Iterable[str] = (),
    ) -> Message:
        seen_ids = set(seen)
        deadline = time.time() + timeout
        while time.time() < deadline:
            for row in self.messages(token):
                mid = str(row.get("id", ""))
                if mid in seen_ids:
                    continue
                msg = self.message(token, mid)
                if predicate(msg):
                    return msg
                seen_ids.add(mid)
            time.sleep(interval)
        raise MailError("no matching message within %.0fs" % timeout)


def _flatten(html) -> str:
    if isinstance(html, str):
        return html
    if isinstance(html, list):
        return "\n".join(str(x) for x in html)
    return ""


def extract_links(text: str) -> list[str]:
    import re

    pattern = "https?://[^\\s\"'()\\[\\]]+"
    return [m.rstrip(".,;)") for m in re.findall(pattern, text or "")]


def extract_codes(text: str, length: int = 6) -> list[str]:
    import re

    return re.findall(r"\b(\d{%d})\b" % length, text or "")
