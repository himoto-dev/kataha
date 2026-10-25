"""Scope synchronisation: pull programs, scopes and exclusions into the local store."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .client import H1Client, H1NotFound
from .store import Store


@dataclass
class SyncReport:
    handle: str
    name: str = ""
    scopes: int = 0
    bounty_scopes: int = 0
    exclusions: int = 0
    asset_types: dict[str, int] = field(default_factory=dict)
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "handle": self.handle,
            "name": self.name,
            "scopes": self.scopes,
            "bounty_scopes": self.bounty_scopes,
            "exclusions": self.exclusions,
            "asset_types": self.asset_types,
            "error": self.error,
        }


def sync_programs(client: H1Client, store: Store) -> list[str]:
    handles: list[str] = []
    for item in client.programs():
        handle = (item.get("attributes") or {}).get("handle") or item.get("id")
        if not handle:
            continue
        store.upsert_program(str(handle), item.get("attributes") or {})
        handles.append(str(handle))
    return handles


def sync_program(client: H1Client, store: Store, handle: str) -> SyncReport:
    report = SyncReport(handle=handle)
    try:
        detail = client.program(handle)
    except H1NotFound:
        report.error = "program not found or not visible to this account"
        return report

    attrs = detail.get("attributes") or {}
    report.name = str(attrs.get("name") or "")
    store.upsert_program(handle, attrs)

    scopes = list(client.structured_scopes(handle))
    report.scopes = store.replace_scopes(handle, scopes)
    for row in scopes:
        body = row.get("attributes") or {}
        kind = str(body.get("asset_type") or "OTHER")
        report.asset_types[kind] = report.asset_types.get(kind, 0) + 1
        if body.get("eligible_for_bounty"):
            report.bounty_scopes += 1

    try:
        exclusions = list(client.scope_exclusions(handle))
        report.exclusions = store.replace_exclusions(handle, exclusions)
    except H1NotFound:
        report.exclusions = 0

    return report


def export_targets(store: Store, handle: str, out_dir: str | Path) -> dict[str, Path]:
    """Write per-asset-type target files plus an exclusions blocklist."""
    root = Path(out_dir) / handle
    root.mkdir(parents=True, exist_ok=True)

    buckets: dict[str, list[str]] = {}
    for row in store.scopes(handle):
        kind = (row["asset_type"] or "OTHER").upper()
        ident = row["asset_identifier"] or ""
        if not ident:
            continue
        buckets.setdefault(kind, []).append(ident)

    written: dict[str, Path] = {}
    for kind, values in buckets.items():
        path = root / f"{kind.lower()}.txt"
        path.write_text("\n".join(sorted(set(values))) + "\n", encoding="utf-8")
        written[kind] = path

    excluded = store.exclusions(handle)
    block = root / "exclusions.txt"
    block.write_text("\n".join(sorted(set(excluded))) + "\n", encoding="utf-8")
    written["EXCLUSIONS"] = block

    manifest = root / "manifest.json"
    manifest.write_text(json.dumps({k: str(v) for k, v in written.items()}, indent=2), encoding="utf-8")
    written["MANIFEST"] = manifest
    return written
