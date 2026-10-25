"""Guerrilla Mail client - fallback provider when mail.tm is unavailable.

Same duck-typed interface as h1ops.mailtm.MailTM: create_account(), messages(),
message(), wait_for(). No API key, no signup.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .mailtm import Account, MailError, Message

BASE = "https://api.guerrillamail.com/ajax.php"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def _call(params: dict) -> dict:
    url = BASE + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", UA)
    req.add_header("Accept", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raise MailError("guerrilla HTTP %d: %s" % (exc.code, exc.reason)) from exc
    except urllib.error.URLError as exc:
        raise MailError("guerrilla network: %s" % exc.reason) from exc
    except json.JSONDecodeError as exc:
        raise MailError("guerrilla returned non-JSON") from exc


class GuerrillaMail:
    provider = "guerrillamail"

    def __init__(self, *, timeout: float = 240.0, interval: float = 5.0) -> None:
        self.timeout = timeout
        self.interval = interval

    def domains(self) -> list[str]:
        return ["guerrillamailblock.com", "sharklasers.com", "guerrillamail.info"]

    def create_account(self, address: str | None = None, password: str | None = None) -> Account:
        body = _call({"f": "get_email_address", "lang": "en", "site": "guerrillamail.com"})
        email = str(body.get("email_addr", ""))
        sid = str(body.get("sid_token", ""))
        if not email or not sid:
            raise MailError("guerrilla did not return an address")
        if address:
            local = address.split("@")[0]
            body2 = _call({"f": "set_email_user", "email_user": local, "sid_token": sid, "lang": "en", "site": "guerrillamail.com"})
            email = str(body2.get("email_addr", email))
        return Account(address=email, password="", account_id=sid, token=sid, provider="guerrillamail")

    def messages(self, token: str) -> list[dict]:
        body = _call({"f": "check_email", "seq": "0", "sid_token": token, "lang": "en", "site": "guerrillamail.com"})
        return body.get("list") or []

    def message(self, token: str, message_id: str) -> Message:
        body = _call({"f": "fetch_email", "email_id": str(message_id), "sid_token": token, "lang": "en", "site": "guerrillamail.com"})
        return Message(
            id=str(body.get("mail_id", message_id)),
            subject=str(body.get("mail_subject", "")),
            from_addr=str(body.get("mail_from", "")),
            intro=str(body.get("mail_excerpt", "")),
            text=re.sub(r"<[^>]+>", " ", str(body.get("mail_body", "") or "")),
            html=str(body.get("mail_body", "") or ""),
            created_at=str(body.get("mail_timestamp", "")),
        )

    def wait_for(self, token: str, predicate, *, timeout: float | None = None, interval: float | None = None, seen=()):
        seen_ids = set(seen)
        budget = timeout or self.timeout
        step = interval or self.interval
        deadline = time.time() + budget
        while time.time() < deadline:
            for row in self.messages(token):
                mid = str(row.get("mail_id", ""))
                if not mid or mid in seen_ids:
                    continue
                msg = self.message(token, mid)
                if predicate(msg):
                    return msg
                seen_ids.add(mid)
            time.sleep(step)
        raise MailError("no matching message within %.0fs" % budget)


def make_mailbox(provider: str = "auto"):
    """Return a working mailbox client, preferring mail.tm then guerrillamail."""
    from .mailtm import MailTM

    order = [provider] if provider != "auto" else ["mail.tm", "mail.gw", "guerrillamail"]
    errors: list[str] = []
    for name in order:
        try:
            if name == "guerrillamail":
                client = GuerrillaMail()
                client.domains()
                return client
            client = MailTM(provider=name, allow_fallback=False, retries=1)
            client.domains()
            return client
        except Exception as exc:  # noqa: BLE001
            errors.append("%s: %s" % (name, str(exc)[:120]))
    raise MailError("no working provider: " + " | ".join(errors))
