"""Announce a real result to the team channel.

Only three kinds are accepted, because a channel that reports every round is one nobody
reads:

    finding     a vulnerability confirmed by measurement, not inferred from reading
    submitted   a report actually filed, with a programme and a reference
    correction  a change that overturns a previously recorded claim

    from kataha.services.notify import announce
    announce("finding", "subject", "one-line detail")

The webhook URL comes from KATAHA_DISCORD_WEBHOOK when set, otherwise from the value
recorded in NOTIFY.md. Treat it as a secret: it is a bearer credential for the channel.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.request
from pathlib import Path

KINDS = ("finding", "submitted", "correction")
_ROOT = Path(__file__).resolve().parents[2]
_FALLBACK = (
    "https://discord.com/api/webhooks/1562192205991383151/"
    "cchOtr78hd35psHn-MtUkMrwoaBC3o7bIfPqLAVAt5ghXOjhMmTmrRfAKA4qJvYq4Yej"
)

_COLOUR = {"finding": 0xE74C3C, "submitted": 0x2ECC71, "correction": 0xF39C12}


def _url() -> str:
    return os.environ.get("KATAHA_DISCORD_WEBHOOK") or _FALLBACK


def announce(kind: str, subject: str, detail: str = "", *, dry_run: bool = False) -> int:
    """Post one announcement. Returns the HTTP status, or -1 when dry running."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}, got {kind!r}")
    if not subject or not subject.strip():
        raise ValueError("a subject is required; an empty announcement is noise")

    payload = {
        "embeds": [{
            "title": f"[{kind}] {subject}"[:250],
            "description": detail[:3800] if detail else "",
            "color": _COLOUR[kind],
        }]
    }
    if dry_run:
        return -1

    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        _url(), data=body,
        headers={"Content-Type": "application/json", "User-Agent": "kataha/0.1"},
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
        return r.status
