"""YesWeHack adapter.

YesWeHack publishes a researcher API: `/v1/programs` for the list,
`/v1/programs/{handle}` for detail and `/v1/programs/{handle}/scopes` for scope.
Authentication is a bearer token and the API answers 401 without one, so the
anonymous mode is explicit and refuses scope rather than guessing at it.
"""

from __future__ import annotations

from typing import Iterator

from kataha.core.errors import ConfigError
from kataha.core.models import Severity
from kataha.ports.platform import Asset, Program, ProgramDetail
from kataha.util.cache import HttpCache

BASE = "https://api.yeswehack.com"
PROGRAMS = BASE + "/v1/programs"


class YesWeHack:
    """BountyPlatform for YesWeHack."""

    name = "yeswehack"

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
                "yeswehack needs a bearer token; the API serves 401 without "
                "one. Pass token=<bearer> to enable programme ingest."
            )
        page = 1
        emitted = 0
        while page <= 100:
            payload = self.cache.get_json(
                f"{PROGRAMS}?page={page}", offline=offline, headers=self._headers()
            )
            rows = payload.get("items") if isinstance(payload, dict) else payload
            if not rows:
                return
            for row in rows:
                handle = (row.get("slug") or row.get("title") or "").strip()
                if not handle:
                    continue
                ceiling = row.get("max_bounty")
                if bounty_only and not (row.get("bounty") or ceiling):
                    continue
                yield Program(
                    platform=self.name,
                    handle=handle,
                    name=row.get("title") or handle,
                    currency=(row.get("currency") or "EUR").upper(),
                    offers_bounty=bool(row.get("bounty") or ceiling),
                    max_severity=_severity(row.get("max_severity")),
                    reward_ceiling=float(ceiling) if ceiling else None,
                    url=f"https://yeswehack.com/programs/{handle}",
                )
                emitted += 1
                if emitted >= limit:
                    return
            pagination = payload.get("pagination") if isinstance(payload, dict) else None
            if not pagination or not pagination.get("next"):
                return
            page += 1

    def program_detail(self, handle: str, offline: bool = False) -> ProgramDetail:
        if self.anonymous:
            raise ConfigError(
                "yeswehack scope needs a bearer token; refusing to report an "
                "empty scope."
            )
        detail = self.cache.get_json(
            f"{PROGRAMS}/{handle}", offline=offline, headers=self._headers()
        )
        scope_payload = self.cache.get_json(
            f"{PROGRAMS}/{handle}/scopes", offline=offline, headers=self._headers()
        )
        ceiling = detail.get("max_bounty")
        program = Program(
            platform=self.name,
            handle=handle,
            name=detail.get("title") or handle,
            currency=(detail.get("currency") or "EUR").upper(),
            offers_bounty=bool(detail.get("bounty") or ceiling),
            max_severity=_severity(detail.get("max_severity")),
            reward_ceiling=float(ceiling) if ceiling else None,
            url=f"https://yeswehack.com/programs/{handle}",
        )
        assets: list[Asset] = []
        exclusions: list[str] = []
        rows = scope_payload.get("items") if isinstance(scope_payload, dict) else scope_payload
        for entry in rows or []:
            target = (entry.get("scope") or entry.get("asset") or "").strip()
            if not target:
                continue
            if entry.get("out_of_scope") or entry.get("outofscope"):
                exclusions.append(target)
                continue
            assets.append(
                Asset(
                    platform=self.name,
                    handle=handle,
                    identifier=target,
                    asset_type=(entry.get("scope_type") or "url").lower(),
                    bounty_eligible=bool(detail.get("bounty") or ceiling),
                    max_severity=_severity(entry.get("max_severity")),
                    instruction=(entry.get("description") or "").strip(),
                )
            )
        return ProgramDetail(program=program, assets=assets, exclusions=exclusions)


def _severity(value: str | None) -> Severity:
    v = (value or "").lower()
    for key, sev in (
        ("critical", Severity.CRITICAL),
        ("high", Severity.HIGH),
        ("medium", Severity.MEDIUM),
        ("low", Severity.LOW),
    ):
        if key in v:
            return sev
    return Severity.INFO