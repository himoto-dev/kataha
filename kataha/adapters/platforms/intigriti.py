"""Intigriti adapter.

Researcher access is split: `/external/researcher/v1/programs` is authenticated and
returns programmes with a bounty ceiling, while the public directory is HTML only.
Scope lives behind the researcher API, so without a token `program_detail` raises
rather than returning an empty list -- an empty list would read as "nothing in
scope", which is a different and dangerous claim.
"""

from __future__ import annotations

from typing import Iterator

from kataha.core.errors import ConfigError
from kataha.core.models import Severity
from kataha.ports.platform import Asset, Program, ProgramDetail
from kataha.util.cache import HttpCache

BASE = "https://api.intigriti.com"
PROGRAMS = BASE + "/external/researcher/v1/programs"


class Intigriti:
    """BountyPlatform for Intigriti."""

    name = "intigriti"

    def __init__(self, token: str | None = None, cache: HttpCache | None = None) -> None:
        self.token = token
        self.cache = cache or HttpCache(ttl=3600, user_agent="kataha/0.1")
        self.anonymous = not bool(token)

    def _headers(self) -> dict[str, str]:
        h = {"Accept": "application/json"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def iter_programs(
        self, offline: bool = False, limit: int = 500, bounty_only: bool = True
    ) -> Iterator[Program]:
        if self.anonymous:
            raise ConfigError(
                "intigriti programme ingest needs an OAuth token; the public "
                "directory is HTML only. Pass token=<bearer> to enable."
            )
        payload = self.cache.get_json(PROGRAMS, offline=offline, headers=self._headers())
        rows = payload if isinstance(payload, list) else payload.get("records") or []
        emitted = 0
        for row in rows:
            handle = (row.get("handle") or row.get("id") or "").strip()
            if not handle:
                continue
            max_bounty = row.get("maxBounty") or {}
            ceiling = max_bounty.get("value") if isinstance(max_bounty, dict) else None
            currency = "EUR"
            if isinstance(max_bounty, dict) and max_bounty.get("currency"):
                currency = max_bounty["currency"]
            # A ceiling of zero means the programme does not pay.
            if bounty_only and not ceiling:
                continue
            yield Program(
                platform=self.name,
                handle=handle,
                name=row.get("name") or handle,
                currency=currency,
                offers_bounty=bool(ceiling),
                max_severity=_severity(row.get("maxSeverity")),
                reward_ceiling=float(ceiling) if ceiling else None,
                url=f"https://app.intigriti.com/programs/{handle}",
            )
            emitted += 1
            if emitted >= limit:
                return

    def program_detail(self, handle: str, offline: bool = False) -> ProgramDetail:
        if self.anonymous:
            raise ConfigError(
                "intigriti scope needs an OAuth token; refusing to report an "
                "empty scope."
            )
        payload = self.cache.get_json(
            f"{PROGRAMS}/{handle}", offline=offline, headers=self._headers()
        )
        row = payload if isinstance(payload, dict) else {}
        max_bounty = row.get("maxBounty") or {}
        ceiling = max_bounty.get("value") if isinstance(max_bounty, dict) else None
        program = Program(
            platform=self.name,
            handle=handle,
            name=row.get("name") or handle,
            currency="EUR",
            offers_bounty=bool(ceiling),
            max_severity=_severity(row.get("maxSeverity")),
            reward_ceiling=float(ceiling) if ceiling else None,
            url=f"https://app.intigriti.com/programs/{handle}",
        )
        assets: list[Asset] = []
        exclusions: list[str] = []
        for entry in row.get("scope") or []:
            target = (entry.get("endpoint") or entry.get("name") or "").strip()
            if not target:
                continue
            kind = (entry.get("type") or "url").lower()
            if kind in ("outofscope", "out_of_scope") or entry.get("inScope") is False:
                exclusions.append(target)
                continue
            assets.append(
                Asset(
                    platform=self.name,
                    handle=handle,
                    identifier=target,
                    asset_type=kind,
                    bounty_eligible=bool(ceiling),
                    max_severity=_severity(entry.get("maxSeverity")),
                    instruction=(entry.get("description") or "").strip(),
                )
            )
        return ProgramDetail(program=program, assets=assets, exclusions=exclusions)


def _severity(value: str | None) -> Severity:
    v = (value or "").lower()
    for key, sev in (
        ("critical", Severity.CRITICAL),
        ("exceptional", Severity.CRITICAL),
        ("high", Severity.HIGH),
        ("medium", Severity.MEDIUM),
        ("low", Severity.LOW),
    ):
        if key in v:
            return sev
    return Severity.INFO