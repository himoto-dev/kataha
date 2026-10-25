"""Watch package advisories and triage their fixes for incomplete patches.

The value is timing: an advisory published hours ago has had no time for the
community to review the patch. This module records every advisory it has seen,
and for each new one with a code reference it captures the fix commit so the
diff can be examined before the fix is widely studied.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

OSV_QUERY = "https://api.osv.dev/v1/query"
STATE = Path("runs/global/advisory-watch.json")

# Packages worth watching: reachable without authentication, or already in scope.
WATCH = [
    ("npm", "next"),
    ("npm", "react-server-dom-webpack"),
    ("npm", "express"),
    ("npm", "axios"),
    ("npm", "jsonwebtoken"),
    ("PyPI", "jinja2"),
    ("PyPI", "werkzeug"),
    ("PyPI", "flask"),
    ("PyPI", "celery"),
    ("PyPI", "pillow"),
    ("Go", "github.com/gin-gonic/gin"),
    ("Go", "github.com/gofiber/fiber/v3"),
    ("Go", "github.com/valyala/fasthttp"),
    ("RubyGems", "rack"),
    ("RubyGems", "sinatra"),
    ("Maven", "com.fasterxml.jackson.core:jackson-databind"),
    ("Maven", "org.springframework:spring-core"),
]

# Advisory text that suggests code execution rather than information exposure.
RCE_WORDS = ("remote code execution", "rce", "arbitrary code", "command injection",
             "code injection", "deserializ", "prototype pollution")


@dataclass
class Advisory:
    id: str
    package: str
    ecosystem: str
    summary: str
    published: str
    aliases: list = field(default_factory=list)
    fix_commits: list = field(default_factory=list)
    fix_versions: list = field(default_factory=list)
    rce_ish: bool = False

    def as_dict(self) -> dict:
        return {"id": self.id, "package": self.package, "ecosystem": self.ecosystem,
                "summary": self.summary[:200], "published": self.published,
                "aliases": self.aliases, "fix_commits": self.fix_commits,
                "fix_versions": self.fix_versions, "rce_ish": self.rce_ish}

    @property
    def key(self) -> str:
        return "%s|%s" % (self.ecosystem, self.id)


def _query(ecosystem: str, name: str) -> list[dict]:
    body = json.dumps({"package": {"ecosystem": ecosystem, "name": name}}).encode()
    req = urllib.request.Request(OSV_QUERY, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "h1-ops-advisory-watch")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode()).get("vulns", [])
    except Exception:  # noqa: BLE001
        return []


def _parse(raw: dict, ecosystem: str, package: str) -> Advisory:
    summary = raw.get("summary") or ""
    low = summary.lower()
    a = Advisory(
        id=raw.get("id", ""),
        package=package,
        ecosystem=ecosystem,
        summary=summary,
        published=raw.get("published", ""),
        aliases=list(raw.get("aliases") or []),
    )
    a.rce_ish = any(w in low for w in RCE_WORDS)
    for ref in raw.get("references") or []:
        url = ref.get("url") or ""
        if "/commit/" in url:
            a.fix_commits.append(url)
        elif "/releases/tag/" in url:
            a.fix_versions.append(url.rsplit("/", 1)[-1])
    return a


def load_state() -> dict:
    if STATE.exists():
        try:
            return json.loads(STATE.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return {"seen": [], "advisories": []}
    return {"seen": [], "advisories": []}


def poll(*, delay: float = 0.3) -> dict:
    """Fetch current advisories and report what is new since the last poll."""
    state = load_state()
    seen = set(state.get("seen") or [])
    known = {a["id"]: a for a in state.get("advisories") or []}

    new: list[Advisory] = []
    all_now: list[Advisory] = []
    for ecosystem, name in WATCH:
        for raw in _query(ecosystem, name):
            a = _parse(raw, ecosystem, name)
            all_now.append(a)
            if a.key not in seen:
                new.append(a)
        time.sleep(delay)

    # Newest first, and code-execution advisories before the rest.
    new.sort(key=lambda a: (not a.rce_ish, a.published), reverse=False)
    new.sort(key=lambda a: a.published, reverse=True)

    state["seen"] = sorted(seen | {a.key for a in all_now})
    merged = {**known, **{a.id: a.as_dict() for a in all_now}}
    state["advisories"] = list(merged.values())
    state["last_poll"] = time.time()
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, indent=1, ensure_ascii=False), encoding="utf-8")

    return {
        "polled": len(WATCH),
        "total_advisories": len(all_now),
        "new": [a.as_dict() for a in new],
        "new_rce": [a.as_dict() for a in new if a.rce_ish],
        "new_with_commits": [a.as_dict() for a in new if a.fix_commits],
    }


def actionable() -> list[dict]:
    """Advisories that name a fix commit, so a diff can be read immediately."""
    state = load_state()
    out = []
    for a in state.get("advisories") or []:
        if a.get("fix_commits"):
            out.append(a)
    out.sort(key=lambda a: a.get("published", ""), reverse=True)
    return out
