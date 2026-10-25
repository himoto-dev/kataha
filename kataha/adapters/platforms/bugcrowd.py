"""Bugcrowd adapter.

Two access modes:

* **Anonymous** -- `/engagements.json` is the endpoint the public programme
  directory itself calls. It lists engagements but not their scope.
* **Authenticated** -- with a session cookie the same endpoint returns the
  researcher's view, and `/engagements/{handle}.json` exposes scope groups.

Scope is the only thing a scanner may act on, so an anonymous adapter reports
programmes and refuses `program_detail` with ConfigError instead of returning an
empty asset list. An empty list would read as "in scope: nothing", which is a
different and dangerous claim.
"""

from __future__ import annotations

import json
from typing import Iterator

from kataha.core.errors import AdapterError, ConfigError
from kataha.core.models import Severity
from kataha.ports.platform import Asset, Program, ProgramDetail
from kataha.util.cache import HttpCache

BASE = "https://bugcrowd.com"
LIST = BASE + "/engagements.json"


class Bugcrowd:
    """:class:`kataha.ports.platform.BountyPlatform` for Bugcrowd."""

    name = "bugcrowd"

    def __init__(self, cookie: str | None = None, cache: HttpCache | None = None) -> None:
        self.cookie = cookie
        self.cache = cache or HttpCache(ttl=3600, user_agent="kataha/0.1")
        self.anonymous = not bool(cookie)

    def _headers(self) -> dict[str, str]:
        h = {"Accept": "application/json"}
        if self.cookie:
            h["Cookie"] = self.cookie
        return h

    def iter_programs(
        self, offline: bool = False, max_pages: int = 20, bounty_only: bool = True
    ) -> Iterator[Program]:
        page = 1
        while page <= max_pages:
            url = f"{LIST}?category=bug_bounty&page={page}"
            try:
                payload = self.cache.get_json(url, offline=offline, headers=self._headers())
            except AdapterError:
                if page == 1:
                    raise
                return
            rows = payload.get("engagements") if isinstance(payload, dict) else None
            if not rows:
                return
            for row in rows:
                handle = (row.get("briefUrl") or row.get("handle") or "").rstrip("/").split("/")[-1]
                if not handle:
                    continue
                # The live payload carries rewardSummary as an object with a
                # human string like "$100 - $15,000"; there is no rewardRange
                # field at all. Reading the wrong name dropped every engagement,
                # which looked exactly like an account with no programmes.
                summary = row.get("rewardSummary")
                if isinstance(summary, dict):
                    payout = str(summary.get("summary") or "")
                else:
                    payout = str(summary or "")
                kind = row.get("productEngagementType")
                kind_label = str((kind or {}).get("label") if isinstance(kind, dict) else kind or "")
                # "Points - $3,000" still pays, but a pure points programme does
                # not, and a Vulnerability Disclosure Programme never does.
                pays = bool(payout) and not payout.strip().lower().startswith("points")
                if bounty_only and not pays:
                    continue
                yield Program(
                    platform=self.name,
                    handle=handle,
                    name=row.get("name") or handle,
                    currency="USD",
                    # A programme with a reward range is the only kind we keep.
                    offers_bounty=pays,
                    max_severity=_severity(row.get("maxSeverity") or row.get("priority")),
                    url=BASE + (row.get("briefUrl") or "/" + handle),
                    policy=kind_label,
                )
            if not payload.get("pagination") or not payload["pagination"].get("next"):
                return
            page += 1

    def program_detail(self, handle: str, offline: bool = False) -> ProgramDetail:
        if self.anonymous:
            raise ConfigError(
                "bugcrowd scope needs a session cookie; anonymous mode lists "
                "programmes only. Pass cookie=<session> to enable scope ingest."
            )
        url = f"{BASE}/{handle}.json"
        payload = self.cache.get_json(url, offline=offline, headers=self._headers())
        attrs = payload.get("engagement") or payload
        program = Program(
            platform=self.name,
            handle=handle,
            name=attrs.get("name") or handle,
            currency="USD",
            offers_bounty=bool(attrs.get("rewardRange")),
            max_severity=_severity(attrs.get("maxSeverity")),
            url=f"{BASE}/{handle}",
        )
        assets: list[Asset] = []
        exclusions: list[str] = []
        for group in payload.get("scope") or payload.get("scopeGroups") or []:
            if isinstance(group, str):
                assets.append(
                    Asset(platform=self.name, handle=handle, identifier=group,
                          asset_type="url", bounty_eligible=True)
                )
                continue
            in_scope = bool(group.get("inScope", True))
            target = (group.get("name") or group.get("target") or "").strip()
            if not target:
                continue
            if not in_scope:
                exclusions.append(target)
                continue
            assets.append(
                Asset(
                    platform=self.name,
                    handle=handle,
                    identifier=target,
                    asset_type=(group.get("category") or "url").lower(),
                    bounty_eligible=bool(group.get("rewarded", True)),
                    max_severity=_severity(group.get("maxSeverity")),
                    instruction=(group.get("description") or "").strip(),
                )
            )
        return ProgramDetail(program=program, assets=assets, exclusions=exclusions)


def _severity(value: str | None) -> Severity:
    v = (value or "").lower()
    for key, sev in (
        ("p1", Severity.CRITICAL), ("critical", Severity.CRITICAL),
        ("p2", Severity.HIGH), ("high", Severity.HIGH),
        ("p3", Severity.MEDIUM), ("medium", Severity.MEDIUM),
        ("p4", Severity.LOW), ("low", Severity.LOW),
    ):
        if key in v:
            return sev
    return Severity.INFO
