"""Subdomain enumeration for wildcard scopes via certificate transparency."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .store import Store

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
OUT = Path("runs/global/subdomains.json")
STATE = Path("runs/global/subenum-state.json")


@dataclass
class EnumResult:
    apexes: int = 0
    found: int = 0
    new: int = 0
    errors: int = 0
    started: float = field(default_factory=time.time)
    finished: float = 0.0

    def as_dict(self) -> dict:
        return {
            "apexes": self.apexes,
            "subdomains_found": self.found,
            "new_this_run": self.new,
            "errors": self.errors,
            "duration_s": round(self.finished - self.started, 1),
        }


def ct_lookup(domain: str, *, timeout: float = 40.0) -> list[str]:
    """certspotter first, then crt.sh as a fallback."""
    names: set[str] = set()

    try:
        url = ("https://api.certspotter.com/v1/issuances?domain=%s"
               "&include_subdomains=true&expand=dns_names" % urllib.parse.quote(domain))
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            rows = json.loads(resp.read().decode("utf-8", "replace"))
        for row in rows:
            for n in row.get("dns_names", []):
                n = str(n).strip().lower()
                if n.startswith("*."):
                    n = n[2:]
                if n.endswith(domain) and "*" not in n and " " not in n:
                    names.add(n)
        if names:
            return sorted(names)
    except Exception:  # noqa: BLE001
        pass

    try:
        url = "https://crt.sh/?q=%25.%s&output=json" % urllib.parse.quote(domain)
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            rows = json.loads(resp.read().decode("utf-8", "replace"))
        for row in rows:
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lower()
                if n.startswith("*."):
                    n = n[2:]
                if n.endswith(domain) and "*" not in n and " " not in n:
                    names.add(n)
    except Exception:  # noqa: BLE001
        pass

    return sorted(names)


def wildcard_apexes(store: Store) -> list[tuple[str, str]]:
    """Return (handle, apex) for every bounty-eligible wildcard scope."""
    rows = list(store.conn.execute("SELECT handle, raw FROM programs"))
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for r in rows:
        try:
            attrs = json.loads(r["raw"] or "{}")
        except json.JSONDecodeError:
            continue
        if not (attrs.get("offers_bounties") and attrs.get("submission_state") == "open"):
            continue
        for sc in store.scopes(r["handle"]):
            if (sc["asset_type"] or "").upper() != "WILDCARD":
                continue
            if not sc["eligible_for_bounty"]:
                continue
            ident = (sc["asset_identifier"] or "").strip()
            if not ident.startswith("*."):
                continue
            # Some scopes list several domains in one field, comma separated.
            for part in ident[2:].split(","):
                apex = part.strip().lower().rstrip(".")
                if not apex or "." not in apex or " " in apex:
                    continue
                if apex in seen:
                    continue
                seen.add(apex)
                out.append((r["handle"], apex))
    return out


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {"done": [], "results": {}}


def save_state(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, indent=1, ensure_ascii=False), encoding="utf-8")


def enumerate_all(store: Store, *, limit: int | None = None, delay: float = 1.5, resume: bool = True) -> EnumResult:
    result = EnumResult()
    apexes = wildcard_apexes(store)
    state = load_state() if resume else {"done": [], "results": {}}
    done = set(state.get("done", []))
    results = state.get("results", {})

    for handle, apex in apexes:
        if apex in done:
            continue
        if limit is not None and result.apexes >= limit:
            break
        result.apexes += 1
        names = ct_lookup(apex)
        if not names:
            result.errors += 1
        before = len(results.get(apex, []))
        results[apex] = names
        result.found += len(names)
        result.new += max(0, len(names) - before)
        done.add(apex)
        state["done"] = sorted(done)
        state["results"] = results
        save_state(state)
        time.sleep(delay)

    result.finished = time.time()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
    return result
