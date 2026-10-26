"""Post a progress note to a Discord webhook.

Discord rejects a body that is not valid UTF-8 and renders mojibake when the bytes
and the declared charset disagree, so the payload is encoded once, explicitly, and
the header says what the bytes are. Japanese text is never escaped to \\uXXXX --
that survives, but it makes the request unreadable when debugging.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field

LIMITS = {
    "title": 256,
    "description": 4096,
    "field_name": 256,
    "field_value": 1024,
    "footer": 2048,
}


@dataclass
class Embed:
    title: str
    description: str = ""
    colour: int = 0x5865F2
    fields: list[tuple[str, str, bool]] = field(default_factory=list)
    footer: str = ""

    def payload(self) -> dict:
        data: dict = {"title": self.title[: LIMITS["title"]]}
        if self.description:
            data["description"] = self.description[: LIMITS["description"]]
        data["color"] = self.colour
        if self.fields:
            data["fields"] = [
                {
                    "name": name[: LIMITS["field_name"]],
                    "value": value[: LIMITS["field_value"]] or "-",
                    "inline": inline,
                }
                for name, value, inline in self.fields
            ]
        if self.footer:
            data["footer"] = {"text": self.footer[: LIMITS["footer"]]}
        return {"embeds": [data]}


def send(webhook_url: str, embed: Embed, timeout: float = 15.0) -> int:
    """Post one embed. Returns the HTTP status; raises only on a transport failure."""
    if not webhook_url.startswith("https://discord.com/api/webhooks/"):
        raise ValueError("not a discord webhook url")
    body = json.dumps(embed.payload(), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        webhook_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "kataha/0.1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(400).decode("utf-8", "replace")
        except Exception:
            pass
        raise RuntimeError(f"discord returned {exc.code}: {detail}") from exc


def load_url(path: str = "discord_session.json") -> str:
    """The webhook is a credential; it lives beside the other session files."""
    import pathlib

    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    url = str(data.get("webhook_url") or "")
    if not url:
        raise ValueError("no webhook_url in " + path)
    return url
