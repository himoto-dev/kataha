"""Decide whether a discovered hostname is covered by a program's scope."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .store import Store

WILDCARD = re.compile(r"^\*\.(.+)$")


@dataclass
class ScopeVerdict:
    host: str
    handle: str = ""
    covered: bool = False
    rule: str = ""
    asset_type: str = ""
    bounty: bool = False
    reason: str = ""

    def as_dict(self) -> dict:
        return {
            "host": self.host,
            "handle": self.handle,
            "covered": self.covered,
            "rule": self.rule,
            "asset_type": self.asset_type,
            "bounty": self.bounty,
            "reason": self.reason,
        }


def _normalise(value: str) -> str:
    v = (value or "").strip().lower()
    v = v.replace("https://", "").replace("http://", "")
    v = v.split("/")[0].split(":")[0]
    return v.rstrip(".")


def load_scopes(store: Store) -> dict[str, list[dict]]:
    """All bounty-eligible scopes grouped by handle."""
    by_handle: dict[str, list[dict]] = {}
    for row in store.conn.execute("SELECT handle, raw FROM programs"):
        try:
            attrs = json.loads(row["raw"] or "{}")
        except json.JSONDecodeError:
            continue
        if not (attrs.get("offers_bounties") and attrs.get("submission_state") == "open"):
            continue
        scopes = []
        for sc in store.scopes(row["handle"]):
            scopes.append({
                "identifier": _normalise(sc["asset_identifier"]),
                "type": (sc["asset_type"] or "").upper(),
                "bounty": bool(sc["eligible_for_bounty"]),
            })
        if scopes:
            by_handle[row["handle"]] = scopes
    return by_handle


def check(host: str, scopes: dict[str, list[dict]], *, prefer_handle: str | None = None) -> ScopeVerdict:
    """Find the most specific in-scope rule that covers this host."""
    target = _normalise(host)
    best = ScopeVerdict(host=target)
    best_len = -1

    order = list(scopes)
    if prefer_handle and prefer_handle in scopes:
        order.remove(prefer_handle)
        order.insert(0, prefer_handle)

    for handle in order:
        for sc in scopes[handle]:
            ident = sc["identifier"]
            if not ident:
                continue
            m = WILDCARD.match(ident)
            if m:
                apex = m.group(1)
                if target == apex or target.endswith("." + apex):
                    score = len(apex)
                    if score > best_len:
                        best_len = score
                        best = ScopeVerdict(target, handle, True, ident, sc["type"], sc["bounty"], "wildcard")
            elif target == ident:
                score = len(ident) + 1000  # exact beats any wildcard
                if score > best_len:
                    best_len = score
                    best = ScopeVerdict(target, handle, True, ident, sc["type"], sc["bounty"], "exact")
            elif sc["type"] in ("URL", "DOMAIN") and ident.endswith("/" + target):
                score = len(ident)
                if score > best_len:
                    best_len = score
                    best = ScopeVerdict(target, handle, True, ident, sc["type"], sc["bounty"], "url-host")

    if not best.covered:
        best.reason = "no matching scope"
    return best


def check_many(hosts: list[str], scopes: dict[str, list[dict]], *, prefer_handle: str | None = None) -> list[ScopeVerdict]:
    return [check(h, scopes, prefer_handle=prefer_handle) for h in hosts]


def is_excluded(host: str, store: Store, handle: str) -> bool:
    """True when the program explicitly lists this asset as out of scope."""
    target = _normalise(host)
    for row in store.conn.execute("SELECT asset_identifier FROM exclusions WHERE handle = ?", (handle,)):
        ident = _normalise(row["asset_identifier"])
        if not ident:
            continue
        m = WILDCARD.match(ident)
        if m:
            apex = m.group(1)
            if target == apex or target.endswith("." + apex):
                return True
        elif target == ident:
            return True
    return False
