"""Discord webhook notifier with rich embeds."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field

WEBHOOK_ENV = "H1OPS_DISCORD_WEBHOOK"
WEBHOOK_FILE = ".webhook"

COLORS = {
    "info": 0x5865F2,
    "progress": 0x3BA55D,
    "finding": 0xED4245,
    "warning": 0xFAA61A,
    "error": 0xEB459E,
}


def webhook_url() -> str:
    url = os.environ.get(WEBHOOK_ENV, "")
    if url:
        return url
    if os.path.exists(WEBHOOK_FILE):
        return open(WEBHOOK_FILE, encoding="utf-8").read().strip()
    return ""


@dataclass
class Embed:
    title: str
    description: str = ""
    color: int = COLORS["info"]
    fields: list[dict] = field(default_factory=list)
    footer: str = ""
    url: str = ""

    def add(self, name: str, value: str, inline: bool = True) -> "Embed":
        self.fields.append({"name": name[:256], "value": value[:1024] or "-", "inline": inline})
        return self

    def as_dict(self) -> dict:
        payload = {
            "title": self.title[:256],
            "description": self.description[:4000],
            "color": self.color,
            "fields": self.fields[:25],
        }
        if self.footer:
            payload["footer"] = {"text": self.footer[:2048]}
        if self.url:
            payload["url"] = self.url
        return payload


def send(embed: Embed, *, url: str = "", username: str = "h1-ops") -> bool:
    target = url or webhook_url()
    if not target:
        return False
    body = json.dumps({"username": username, "embeds": [embed.as_dict()]}).encode("utf-8")
    req = urllib.request.Request(target, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "h1ops/0.1")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status in (200, 204)
    except urllib.error.HTTPError as exc:
        raise RuntimeError("discord HTTP %d: %s" % (exc.code, exc.read()[:200])) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError("discord network: %s" % exc.reason) from exc


STATE_FILE = "state/notified.json"


def _load_state() -> dict:
    try:
        return json.loads(open(STATE_FILE, encoding="utf-8").read())
    except Exception:  # noqa: BLE001
        return {}


def _save_state(state: dict) -> None:
    import pathlib

    pathlib.Path(STATE_FILE).parent.mkdir(parents=True, exist_ok=True)
    open(STATE_FILE, "w", encoding="utf-8").write(json.dumps(state, indent=1))


def send_once(key: str, embed: Embed, *, url: str = "") -> bool:
    """Send an embed only if this key was never sent before."""
    state = _load_state()
    if key in state:
        return False
    ok = send(embed, url=url)
    if ok:
        state[key] = {"sent_at": __import__("time").time(), "title": embed.title[:120]}
        _save_state(state)
    return ok


def notify_progress(stage: str, detail: str, **metrics) -> bool:
    embed = Embed(title="進行: " + stage, description=detail, color=COLORS["progress"])
    for key, value in metrics.items():
        embed.add(key, str(value))
    embed.footer = "h1-ops deep scan"
    return send(embed)


def notify_finding(title: str, severity: str, asset: str, impact: str, evidence: str, url: str = "") -> bool:
    color = COLORS["finding"] if severity.lower() in ("high", "critical") else COLORS["warning"]
    embed = Embed(title="所見: " + title, description=impact[:2000], color=color, url=url)
    embed.add("重要度", severity.upper())
    embed.add("対象", asset)
    embed.add("証拠", evidence[:900], inline=False)
    embed.footer = "h1-ops"
    return send(embed)
