"""Intigriti adapter.

Authentication is a Personal Access Token sent as "Authorization: Bearer <PAT>",
per the researcher API documentation. The browser session cookie does not work
against the API at all -- it returns 401 for every cookie name -- so a session value
is not a substitute for a token.

Endpoints, from the published Swagger:

    GET /v1/programs                       list, paginated, records[] and maxCount
    GET /v1/programs/{programId}           detail, including domains and rules

The rules payload carries the programme policy as markdown plus a safeHarbour
flag, which is exactly what the policy gate needs; scope lives in
domains.content[] where each entry names an endpoint, a type and a tier such as
"No Bounty".
"""

from __future__ import annotations

from typing import Iterator

from kataha.core.errors import AdapterError, ConfigError
from kataha.core.models import Severity
from kataha.ports.platform import Asset, Program, ProgramDetail
from kataha.util.cache import HttpCache

BASE = "https://api.intigriti.com"
ROOT = BASE + "/external/researcher/v1"
PROGRAMS = ROOT + "/programs"
PAGE = 100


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
            h["Authorization"] = "Bearer " + self.token
        return h

    def _require_token(self) -> None:
        if self.anonymous:
            raise ConfigError(
                "intigriti needs a Personal Access Token (Authorization: Bearer). "
                "A browser session cookie returns 401 for every cookie name, so it "
                "is not a substitute."
            )

    def iter_programs(
        self, offline: bool = False, limit: int = 500, bounty_only: bool = True
    ) -> Iterator[Program]:
        self._require_token()
        offset = 0
        emitted = 0
        while emitted < limit:
            url = PROGRAMS + "?limit=" + str(PAGE) + "&offset=" + str(offset)
            payload = self.cache.get_json(url, offline=offline, headers=self._headers())
            if not isinstance(payload, dict):
                return
            rows = payload.get("records") or []
            if not rows:
                return
            for row in rows:
                handle = (row.get("handle") or "").strip()
                if not handle:
                    continue
                ceiling = _money(row.get("maxBounty"))
                # A zero ceiling is either a disclosure programme or a points
                # programme; neither pays, so neither is a target.
                if bounty_only and not ceiling:
                    continue
                yield Program(
                    platform=self.name,
                    handle=handle,
                    name=row.get("name") or handle,
                    currency=_currency(row.get("maxBounty")),
                    offers_bounty=bool(ceiling),
                    max_severity=Severity.INFO,
                    reward_ceiling=float(ceiling) if ceiling else None,
                    url="https://app.intigriti.com/programs/" + handle,
                    state=(row.get("status") or {}).get("value") or "",
                    submission_state=_uuid(row.get("id")),
                )
                emitted += 1
                if emitted >= limit:
                    return
            offset += len(rows)
            if offset >= int(payload.get("maxCount") or 0):
                return

    def program_detail(self, handle: str, offline: bool = False) -> ProgramDetail:
        self._require_token()
        program_id = self._id_for(handle, offline=offline)
        if not program_id:
            raise AdapterError("intigriti has no programme with handle " + repr(handle))
        try:
            payload = self.cache.get_json(
                PROGRAMS + "/" + program_id, offline=offline, headers=self._headers()
            )
        except AdapterError as exc:
            if "403" in str(exc):
                # 403 here is access control, not a failure: programmes with
                # confidentiality "Registered" or "Application" hide their scope
                # until the researcher has been accepted. Saying so is the honest
                # report; an empty asset list would read as "nothing in scope".
                raise AdapterError(
                    "intigriti programme " + repr(handle) + " requires acceptance "
                    "before its scope is visible (confidentiality level is not public)"
                ) from None
            raise
        row = payload if isinstance(payload, dict) else {}
        rules = ((row.get("rulesOfEngagement") or {}).get("content")) or {}
        policy = str((rules or {}).get("description") or "")

        assets: list[Asset] = []
        exclusions: list[str] = []
        pays_anything = False
        for entry in ((row.get("domains") or {}).get("content") or []):
            endpoint = str(entry.get("endpoint") or "").strip()
            if not endpoint:
                continue
            tier = str((entry.get("tier") or {}).get("value") or "")
            kind = str((entry.get("type") or {}).get("value") or "").lower()
            if "out of scope" in kind or "out of scope" in tier.lower():
                exclusions.append(endpoint)
                continue
            bounty = "no bounty" not in tier.lower()
            pays_anything = pays_anything or bounty
            assets.append(
                Asset(
                    platform=self.name,
                    handle=handle,
                    identifier=endpoint,
                    asset_type=_asset_type(kind),
                    bounty_eligible=bounty,
                    submission_eligible=True,
                    max_severity=Severity.INFO,
                    instruction=str(entry.get("description") or "").strip()[:400],
                )
            )

        program = Program(
            platform=self.name,
            handle=handle,
            name=row.get("name") or handle,
            currency="EUR",
            offers_bounty=pays_anything,
            max_severity=Severity.INFO,
            url="https://app.intigriti.com/programs/" + handle,
            policy=policy,
            state=(row.get("status") or {}).get("value") or "",
            submission_state=program_id,
            gold_standard_safe_harbor=bool((rules or {}).get("safeHarbour")),
        )
        return ProgramDetail(program=program, assets=assets, exclusions=exclusions)

    def _id_for(self, handle: str, offline: bool = False) -> str:
        """Resolve a handle to the identifier the detail endpoint wants."""
        offset = 0
        while True:
            url = PROGRAMS + "?limit=" + str(PAGE) + "&offset=" + str(offset)
            payload = self.cache.get_json(url, offline=offline, headers=self._headers())
            if not isinstance(payload, dict):
                return ""
            rows = payload.get("records") or []
            if not rows:
                return ""
            for row in rows:
                if (row.get("handle") or "").strip() == handle:
                    return _uuid(row.get("id"))
            offset += len(rows)
            if offset >= int(payload.get("maxCount") or 0):
                return ""


def _money(value) -> float:
    if isinstance(value, dict):
        try:
            return float(value.get("value") or 0.0)
        except (TypeError, ValueError):
            return 0.0
    return 0.0


def _currency(value) -> str:
    if isinstance(value, dict) and value.get("currency"):
        return str(value["currency"]).upper()
    return "EUR"


def _uuid(value) -> str:
    return str(value or "").strip()


def _asset_type(kind: str) -> str:
    low = (kind or "").lower()
    if "wildcard" in low:
        return "wildcard"
    if "api" in low:
        return "api"
    if "android" in low or "ios" in low or "mobile" in low:
        return "mobile"
    if "ip" in low or "cidr" in low:
        return "cidr"
    return "url"
