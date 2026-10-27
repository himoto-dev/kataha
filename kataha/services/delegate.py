"""Delegate a question to one of the registered A6API models.

The harness mounts each model as a tool of its own (`subagent_vision`,
`subagent_sol`, `subagent_kimi`), but those tools only exist after the harness
restarts with the patched configuration. This module reaches the same models over
their HTTP API, so a delegation works from the first round rather than after a
restart.

    from kataha.services.delegate import ask
    ask("sol", "Is this Schnorr verification sound?", context=code)

    ask("vision", "...", images=[b"...png"])   # vision payload
    ask("kimi", "...", context=huge_text)      # large-context recall

Role separation, not model names, is the interface: the caller picks the capability.
"""

from __future__ import annotations

import base64
import json
import os
import re
import ssl
import urllib.request
from pathlib import Path

ENDPOINT = "https://api.a6api.com/v1/chat/completions"
CREDENTIALS = Path(os.environ.get("KATAHA_CREDENTIALS", r"C:\Users\IH\.dsh\.credentials.yaml"))

#: Capability -> model id. The role names are the interface; the ids are an implementation detail.
ROLES = {
    "default": "deepseek-v4.1-flash-1017",
    "vision": "deepseek-v4-flash-vision-exp",
    "sol": "gpt-6.1-sol",
    "kimi": "kimi-k3.1-pro",
    "opus": "claude-opus-5-5",
}


def _api_key() -> str:
    env = os.environ.get("A6API_API_KEY")
    if env:
        return env
    if not CREDENTIALS.exists():
        raise RuntimeError(f"no A6API key: set A6API_API_KEY or provide {CREDENTIALS}")
    text = CREDENTIALS.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"A6API_API_KEY:\s*(\S+)", text)
    if not m:
        raise RuntimeError("A6API_API_KEY not found in the credentials file")
    return m.group(1).strip("'\"")


def ask(role: str, prompt: str, *, context: str = "", images: list[bytes] | None = None,
        max_tokens: int = 4000, system: str = "") -> str:
    """Send one prompt to the model that owns `role`. Returns its text reply."""
    if role not in ROLES:
        raise ValueError(f"role must be one of {sorted(ROLES)}, got {role!r}")
    if not prompt.strip():
        raise ValueError("an empty prompt wastes a model call")

    content: list[dict] = [{"type": "text", "text": prompt + (("\n\n" + context) if context else "")}]
    for img in (images or []):
        content.append({
            "type": "image_url",
            "image_url": {"url": "data:image/png;base64," + base64.b64encode(img).decode()},
        })

    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": content if images else content[0]["text"]})

    body = json.dumps({"model": ROLES[role], "max_tokens": max_tokens,
                       "messages": messages}).encode("utf-8")
    req = urllib.request.Request(
        ENDPOINT, data=body,
        headers={"Authorization": "Bearer " + _api_key(),
                 "Content-Type": "application/json", "User-Agent": "kataha/0.1"},
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=300, context=ctx) as r:
        d = json.loads(r.read(4_000_000).decode("utf-8", "replace"))
    choices = d.get("choices") or []
    if not choices:
        raise RuntimeError(f"no choices in reply: {json.dumps(d)[:300]}")
    return choices[0].get("message", {}).get("content", "")
