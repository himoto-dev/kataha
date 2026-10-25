"""HackerOne adapter.

Two endpoints matter for targeting:

    GET /v1/hackers/programs                       programmes we may hunt
    GET /v1/hackers/programs/{handle}/structured_scopes

The scope endpoint is the authoritative answer to "what may I touch". Every
scanner in this project must consult it before sending a request, so the adapter
normalises it into :class:`kataha.ports.platform.Asset` and reports exclusions
separately rather than filtering silently -- a silently dropped exclusion looks
like permission.
"""

from __future__ import annotations

import base64
import json
from typing import Iterator

from kataha.core.errors import AdapterError, ConfigError
from kataha.core.models import Severity
from kataha.ports.platform import Asset, Program, ProgramDetail
from kataha.util.cache import HttpCache

BASE = "https://api.hackerone.com/v1"


class HackerOne:
    """:class:`kataha.ports.platform.BountyPlatform` for HackerOne."""

    name = "hackerone"

    def __init__(self, username: str, token: str, cache: HttpCache | None = None) -> None:
        if not username or not token:
            raise ConfigError("hackerone needs username and token")
        self.username = username
        self.token = token
        self.cache = cache or HttpCache(ttl=3600, user_agent="kataha/0.1")
        raw = f"{username}:{token}".encode()
        self._auth = "Basic " + base64.b64encode(raw).decode()

    def _get(self, path: str, offline: bool = False) -> dict:
        url = BASE + path
        payload = self.cache.get_json(
            url, offline=offline, headers={"Authorization": self._auth}
        )
        if not isinstance(payload, dict):
            raise AdapterError(f"unexpected payload from {path}")
        return payload

    def iter_programs(self, offline: bool = False, page_size: int = 100) -> Iterator[Program]:
        page = 1
        while True:
            q = f"?page%5Bnumber%5D={page}&page%5Bsize%5D={page_size}"
            payload = self._get("/hackers/programs" + q, offline=offline)
            data = payload.get("data") or []
            if not data:
                return
            for item in data:
                attrs = item.get("attributes") or {}
                yield Program(
                    platform=self.name,
                    handle=attrs.get("handle") or item.get("id") or "",
                    name=attrs.get("name") or "",
                    currency=(attrs.get("currency") or "usd").upper(),
                    offers_bounty=bool(attrs.get("offers_bounties")),
                    max_severity=_severity(attrs.get("severity")),
                    url=attrs.get("submission_state") and
                        f"https://hackerone.com/{attrs.get('handle')}" or "",
                    # Carried through so selection can read the policy text rather
                    # than guess whether automated work is welcome.
                    policy=attrs.get("policy") or "",
                    started_accepting_at=attrs.get("started_accepting_at") or "",
                    gold_standard_safe_harbor=bool(attrs.get("gold_standard_safe_harbor")),
                    open_scope=bool(attrs.get("open_scope")),
                    valid_reports=int(attrs.get("number_of_valid_reports_for_user") or 0),
                    state=attrs.get("state") or "",
                    submission_state=attrs.get("submission_state") or "",
                )
            if len(data) < page_size:
                return
            page += 1
            if page > 100:
                return

    def program_detail(self, handle: str, offline: bool = False) -> ProgramDetail:
        prog_payload = self._get(f"/hackers/programs/{handle}", offline=offline)
        # The list endpoint wraps each programme in {"data": [...]}; the detail
        # endpoint returns the programme object itself. Reading only the wrapped
        # shape left every attribute empty here -- including the policy, which is
        # the one field that must never be silently missing.
        node = prog_payload.get("data")
        if not isinstance(node, dict):
            node = prog_payload if "attributes" in prog_payload else {}
        attrs = node.get("attributes") or {}
        assets: list[Asset] = []
        exclusions: list[str] = []
        page = 1
        while True:
            q = f"?page%5Bnumber%5D={page}&page%5Bsize%5D=100"
            payload = self._get(
                f"/hackers/programs/{handle}/structured_scopes" + q, offline=offline
            )
            rows = payload.get("data") or []
            if not rows:
                break
            for row in rows:
                a = row.get("attributes") or {}
                ident = (a.get("asset_identifier") or "").strip()
                if not ident:
                    continue
                if not a.get("eligible_for_submission", True):
                    exclusions.append(ident)
                    continue
                assets.append(
                    Asset(
                        platform=self.name,
                        handle=handle,
                        identifier=ident,
                        asset_type=(a.get("asset_type") or "").lower(),
                        bounty_eligible=bool(a.get("eligible_for_bounty")),
                        submission_eligible=bool(a.get("eligible_for_submission", True)),
                        max_severity=_severity(a.get("max_severity")),
                        instruction=(a.get("instruction") or "").strip(),
                    )
                )
            if len(rows) < 100:
                break
            page += 1
            if page > 50:
                break
        # Program-level "offers_bounties" is not authoritative: programmes such
        # as wordpress and gitlab return False there while every asset is marked
        # bounty-eligible. Deriving it from the assets is the accurate reading and
        # it is what decides whether a hunt is worth a round at all.
        pays = any(a.bounty_eligible for a in assets)
        best = max(
            (a.max_severity for a in assets),
            key=lambda s: s.rank,
            default=_severity(attrs.get("severity")),
        )
        program = Program(
            platform=self.name,
            handle=handle,
            name=attrs.get("name") or handle,
            currency=(attrs.get("currency") or "usd").upper(),
            offers_bounty=pays or bool(attrs.get("offers_bounties")),
            max_severity=best,
            url=f"https://hackerone.com/{handle}",
            # Carried here as well as in iter_programs. Leaving it out made the
            # selection see an empty policy, which reads as "no prohibition" --
            # a fail-open on the one check that must never fail open.
            policy=attrs.get("policy") or "",
            started_accepting_at=attrs.get("started_accepting_at") or "",
            gold_standard_safe_harbor=bool(attrs.get("gold_standard_safe_harbor")),
            open_scope=bool(attrs.get("open_scope")),
            valid_reports=int(attrs.get("number_of_valid_reports_for_user") or 0),
            state=attrs.get("state") or "",
            submission_state=attrs.get("submission_state") or "",
        )
        return ProgramDetail(program=program, assets=assets, exclusions=exclusions)


def _severity(value) -> Severity:
    """Accept the several shapes H1 uses for severity.

    The API returns a plain string on some endpoints and {"rating": ...} on
    others, so normalising here keeps callers free of that detail.
    """
    if isinstance(value, dict):
        value = value.get("rating") or value.get("severity") or ""
    v = str(value or "").strip().lower()
    if v.startswith("critical"):
        return Severity.CRITICAL
    if v.startswith("high"):
        return Severity.HIGH
    if v.startswith("medium"):
        return Severity.MEDIUM
    if v.startswith("low"):
        return Severity.LOW
    return Severity.INFO
