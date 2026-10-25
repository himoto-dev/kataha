"""Adapters against the payload shapes the live APIs actually return.

Each of these was written from a recorded response, because the documented field
names and the real ones disagree often enough that guessing wasted rounds: Bugcrowd
sends rewardSummary where the adapter read rewardRange, which silently dropped every
engagement.
"""

from __future__ import annotations

import pytest

from kataha.adapters.platforms.bugcrowd import Bugcrowd
from kataha.adapters.platforms.intigriti import Intigriti
from kataha.adapters.platforms.yeswehack import YesWeHack
from kataha.core.errors import ConfigError


class _Cache:
    """Serves canned payloads keyed by a substring of the URL."""

    def __init__(self, routes):
        self.routes = routes
        self.seen: list[str] = []

    def get_json(self, url, offline=False, headers=None):
        self.seen.append(url)
        for needle, payload in self.routes.items():
            if needle in url:
                if isinstance(payload, Exception):
                    raise payload
                return payload
        return {}


# -- Bugcrowd --------------------------------------------------------------

_BUGCROWD_LIST = {
    "engagements": [
        {"briefUrl": "/engagements/pays-well", "name": "Pays Well",
         "rewardSummary": {"summary": "$100 - $15,000"},
         "productEngagementType": {"label": "Bug Bounty"}},
        {"briefUrl": "/engagements/points-only", "name": "Points Only",
         "rewardSummary": {"summary": "Points - $3,000"},
         "productEngagementType": {"label": "Bug Bounty"}},
        {"briefUrl": "/engagements/no-reward", "name": "No Reward",
         "productEngagementType": {"label": "VDP"}},
    ]
}


def test_bugcrowd_reads_reward_summary_not_reward_range():
    progs = list(Bugcrowd(cookie="s=1", cache=_Cache({"engagements.json": _BUGCROWD_LIST})).iter_programs())
    assert [p.handle for p in progs] == ["pays-well"]


def test_bugcrowd_drops_a_points_only_programme():
    """'Points - $3,000' is not a bounty, whatever the leading number suggests."""
    progs = list(Bugcrowd(cookie="s=1", cache=_Cache({"engagements.json": _BUGCROWD_LIST})).iter_programs())
    assert "points-only" not in [p.handle for p in progs]


def test_bugcrowd_anonymous_program_detail_refuses():
    with pytest.raises(ConfigError):
        Bugcrowd(cache=_Cache({})).program_detail("x")


# -- Intigriti -------------------------------------------------------------

_INTIGRITI_LIST = {
    "records": [
        {"id": "uuid-1", "handle": "pays", "name": "Pays",
         "maxBounty": {"value": 5000.0, "currency": "EUR"},
         "status": {"id": 3, "value": "Open"}},
        {"id": "uuid-2", "handle": "vdp", "name": "VDP",
         "maxBounty": {"value": 0.0, "currency": "EUR"}},
    ],
    "maxCount": 2,
}

_INTIGRITI_DETAIL = {
    "id": "uuid-1", "handle": "pays", "name": "Pays",
    "domains": {"content": [
        {"endpoint": "*.example.com", "type": {"value": "Wildcard"},
         "tier": {"value": "Bounty"}, "description": "any subdomain"},
        {"endpoint": "legacy.example.com", "type": {"value": "Web application"},
         "tier": {"value": "No Bounty"}, "description": "retired"},
    ]},
    "rulesOfEngagement": {"content": {"description": "Do not run automated tools.",
                                     "safeHarbour": True}},
}


def test_intigriti_drops_zero_ceiling_programmes():
    progs = list(Intigriti(token="t", cache=_Cache({"programs": _INTIGRITI_LIST})).iter_programs())
    assert [p.handle for p in progs] == ["pays"]


def test_intigriti_scope_marks_no_bounty_assets():
    cache = _Cache({"programs?": _INTIGRITI_LIST, "programs/uuid-1": _INTIGRITI_DETAIL})
    detail = Intigriti(token="t", cache=cache).program_detail("pays")
    # A "No Bounty" tier stays in scope; it only means the report is unpaid.
    # Treating it as out of scope would drop real targets.
    assert [a.identifier for a in detail.assets] == ["*.example.com", "legacy.example.com"]
    assert detail.assets[0].asset_type == "wildcard"
    assert detail.assets[0].bounty_eligible is True
    assert detail.assets[1].bounty_eligible is False


def test_intigriti_carries_the_rules_as_policy():
    cache = _Cache({"programs?": _INTIGRITI_LIST, "programs/uuid-1": _INTIGRITI_DETAIL})
    detail = Intigriti(token="t", cache=cache).program_detail("pays")
    assert "automated tools" in detail.program.policy
    assert detail.program.gold_standard_safe_harbor is True


def test_intigriti_without_a_token_refuses():
    with pytest.raises(ConfigError):
        list(Intigriti(cache=_Cache({})).iter_programs())


# -- YesWeHack -------------------------------------------------------------

_YW_LIST = {
    "items": [
        {"slug": "pays", "title": "Pays", "bounty": True,
         "bounty_reward_max": 3500, "bounty_reward_min": 50, "public": True},
        {"slug": "free", "title": "Free", "bounty": False, "bounty_reward_max": None},
        {"slug": "gone", "title": "Gone", "bounty": True, "bounty_reward_max": 100,
         "disabled": True},
    ],
    "pagination": {"last_page": 1},
}

_YW_DETAIL = {
    "title": "Pays", "bounty": True, "bounty_reward_max": 3500, "public": True,
    "scopes": [
        {"scope": "https://portal.example", "scope_type": "web-application",
         "asset_value": "CRITICAL", "scope_type_name": "Web application"},
        {"scope": "api.example.com", "scope_type": "api", "asset_value": "HIGH"},
    ],
    "rules": "Report responsibly.",
}


def test_yeswehack_skips_disabled_programmes():
    progs = list(YesWeHack(token="t", cache=_Cache({"programs": _YW_LIST})).iter_programs())
    assert [p.handle for p in progs] == ["pays"]


def test_yeswehack_scope_keeps_asset_severity():
    cache = _Cache({"programs/": _YW_DETAIL, "programs": _YW_LIST})
    detail = YesWeHack(token="t", cache=cache).program_detail("pays")
    assert len(detail.assets) == 2
    assert detail.assets[0].max_severity.value == "critical"
    assert detail.assets[1].asset_type == "api"
    assert detail.program.max_severity.value == "critical"


def test_yeswehack_without_a_token_refuses():
    with pytest.raises(ConfigError):
        list(YesWeHack(cache=_Cache({})).iter_programs())
