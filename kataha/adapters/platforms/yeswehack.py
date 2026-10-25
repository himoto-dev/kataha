"""YesWeHack adapter.

Authentication is a Bearer token. The token comes from the web app's access_token
and is not the same thing as any of its cookies: the cookies drive the browser
session, the token drives api.yeswehack.com.

Endpoints:

    GET /programs            items[] plus pagination
    GET /programs/{slug}     detail, including scopes[] and the rules markdown

The detail payload is the richest of the four platforms: each scope carries a
scope_type, an asset_value and a report_count, and the rules arrive as markdown,
which is exactly what the policy gate reads.
"""

from __future__ import annotations

from typing import Iterator

from kataha.core.errors import AdapterError, ConfigError
from kataha.core.models import Severity
from kataha.ports.platform import Asset, Program, ProgramDetail
from kataha.util.cache import HttpCache

BASE = "https://api.yeswehack.com"
PROGRAMS = BASE + "/programs"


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
            h["Authorization"] = "Bearer " + self.token
        return h

    def iter_programs(
        self, offline: bool = False, limit: int = 500, bounty_only: bool = True
    ) -> Iterator[Program]:
        if self.anonymous:
            raise ConfigError(
                "yeswehack needs a Bearer access_token; its cookies only drive the "
                "web session and api.yeswehack.com returns 401 without the token."
            )
        page = 1
        emitted = 0
        while emitted < limit:
            url = PROGRAMS + "?page=" + str(page)
            payload = self.cache.get_json(url, offline=offline, headers=self._headers())
            if not isinstance(payload, dict):
                return
            rows = payload.get("items") or []
            if not rows:
                return
            for row in rows:
                slug = str(row.get("slug") or "").strip()
                if not slug:
                    continue
                pays = bool(row.get("bounty")) and bool(row.get("bounty_reward_max"))
                if bounty_only and not pays:
                    continue
                if row.get("disabled") or row.get("archived"):
                    continue
                ceiling = row.get("bounty_reward_max")
                yield Program(
                    platform=self.name,
                    handle=slug,
                    name=row.get("title") or slug,
                    currency="EUR",
                    offers_bounty=pays,
                    max_severity=_asset_severity(None),
                    reward_ceiling=float(ceiling) if ceiling else None,
                    url="https://yeswehack.com/programs/" + slug,
                    submission_state="open" if row.get("public") else "private",
                )
                emitted += 1
                if emitted >= limit:
                    return
            page += 1
            pagination = payload.get("pagination") or {}
            if page > int(pagination.get("last_page") or page):
                return

    def program_detail(self, handle: str, offline: bool = False) -> ProgramDetail:
        if self.anonymous:
            raise ConfigError(
                "yeswehack scope needs a Bearer access_token; refusing to report an "
                "empty scope."
            )
        try:
            payload = self.cache.get_json(
                PROGRAMS + "/" + handle, offline=offline, headers=self._headers()
            )
        except AdapterError as exc:
            raise AdapterError(
                "yeswehack programme " + repr(handle) + " could not be read: " + str(exc)
            ) from None
        row = payload if isinstance(payload, dict) else {}

        assets: list[Asset] = []
        exclusions: list[str] = []
        best = Severity.INFO
        # out_of_scope is a separate top-level list of free-text rules such as
        # "All domains not listed In-Scope". Ignoring it reported zero exclusions
        # for every YesWeHack programme, which reads as "everything else is fair
        # game" -- the opposite of what the programme says.
        for rule in row.get("out_of_scope") or []:
            text = str(rule or "").strip()
            if text:
                exclusions.append(text)
        for entry in row.get("scopes") or []:
            target = str(entry.get("scope") or "").strip()
            if not target:
                continue
            kind = str(entry.get("scope_type") or "web-application").lower()
            severity = _asset_severity(entry.get("asset_value"))
            best = severity if severity.rank > best.rank else best
            assets.append(
                Asset(
                    platform=self.name,
                    handle=handle,
                    identifier=target,
                    asset_type=_asset_type(kind),
                    bounty_eligible=True,
                    submission_eligible=True,
                    max_severity=severity,
                    instruction=str(entry.get("scope_type_name") or "")[:200],
                )
            )

        ceiling = row.get("bounty_reward_max")
        program = Program(
            platform=self.name,
            handle=handle,
            name=row.get("title") or handle,
            currency="EUR",
            offers_bounty=bool(row.get("bounty")) and bool(ceiling),
            max_severity=best,
            reward_ceiling=float(ceiling) if ceiling else None,
            url="https://yeswehack.com/programs/" + handle,
            policy=str(row.get("rules") or ""),
            state="disabled" if row.get("disabled") else "open",
            submission_state="public" if row.get("public") else "private",
        )
        return ProgramDetail(program=program, assets=assets, exclusions=exclusions)


def _asset_severity(value) -> Severity:
    text = str(value or "").lower()
    if "critical" in text:
        return Severity.CRITICAL
    if "high" in text:
        return Severity.HIGH
    if "medium" in text:
        return Severity.MEDIUM
    if "low" in text:
        return Severity.LOW
    return Severity.INFO


def _asset_type(kind: str) -> str:
    low = (kind or "").lower()
    if "api" in low:
        return "api"
    if "android" in low or "ios" in low or "mobile" in low:
        return "mobile"
    if "ip" in low or "cidr" in low or "range" in low:
        return "cidr"
    if "wildcard" in low:
        return "wildcard"
    if "source" in low:
        return "source_code"
    return "url"
