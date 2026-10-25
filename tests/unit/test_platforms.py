"""Platform adapter tests.

No network. Each adapter is fed a recorded payload shape and must:

* keep only programmes that actually pay (YG: no reward, no target)
* refuse to synthesise scope when unauthenticated, because an empty asset list
  reads as "nothing in scope" and that is a different claim from "not configured"
"""

from __future__ import annotations

import pytest

from kataha.adapters.platforms import BOUNTY_PLATFORMS, REGISTRY, build
from kataha.adapters.platforms.bugcrowd import Bugcrowd
from kataha.adapters.platforms.intigriti import Intigriti
from kataha.adapters.platforms.yeswehack import YesWeHack
from kataha.core.errors import ConfigError


class _FakeCache:
    """Returns recorded payloads by substring match on the URL."""

    def __init__(self, routes: dict[str, object]) -> None:
        self.routes = routes

    def get_json(self, url, *, offline=False, headers=None, **_):
        for needle, payload in self.routes.items():
            if needle in url:
                return payload
        raise AssertionError("unexpected url: " + url)

    @staticmethod
    def build(base, **params):
        from urllib.parse import urlencode

        clean = {k: v for k, v in params.items() if v is not None}
        return base + ("?" + urlencode(clean) if clean else "")


def test_registry_covers_exactly_the_paying_platforms():
    assert set(REGISTRY) == {"hackerone", "bugcrowd", "intigriti", "yeswehack"}
    assert set(BOUNTY_PLATFORMS) == set(REGISTRY)


def test_unknown_platform_raises_with_the_known_list():
    with pytest.raises(KeyError) as exc:
        build("synack")
    assert "hackerone" in str(exc.value)


def test_anonymous_adapters_refuse_scope_instead_of_returning_empty():
    for cls in (Bugcrowd, Intigriti, YesWeHack):
        adapter = cls()
        assert adapter.anonymous is True
        with pytest.raises(ConfigError):
            adapter.program_detail("anything")


def test_bugcrowd_keeps_only_rewarded_programmes():
    # The live payload has no rewardRange field; rewardSummary is what carries
    # the range, and reading the other name dropped every engagement silently.
    cache = _FakeCache({
        "engagements.json": {
            "engagements": [
                {"name": "Pays", "briefUrl": "https://bugcrowd.com/pays",
                 "rewardSummary": {"summary": "$500-$5000"}},
                {"name": "NoReward", "briefUrl": "https://bugcrowd.com/noreward",
                 "rewardSummary": {"summary": ""}},
            ],
            "pagination": {},
        }
    })
    programs = list(Bugcrowd(cache=cache).iter_programs())
    assert [p.handle for p in programs] == ["pays"]
    assert programs[0].offers_bounty is True


def test_bugcrowd_scope_filters_out_of_scope_into_exclusions():
    cache = _FakeCache({
        "pays.json": {
            "engagement": {"name": "Pays", "rewardRange": "$500"},
            "scope": [
                {"name": "app.example.com", "category": "url", "inScope": True},
                {"name": "internal.example.com", "category": "url", "inScope": False},
            ],
        }
    })
    detail = Bugcrowd(cookie="session=abc", cache=cache).program_detail("pays")
    assert [a.identifier for a in detail.assets] == ["app.example.com"]
    assert detail.exclusions == ["internal.example.com"]


def test_intigriti_drops_programmes_without_a_bounty_ceiling():
    cache = _FakeCache({
        "programs": {
            "records": [
                {"id": "uuid-a", "handle": "paid", "name": "Paid",
                 "maxBounty": {"value": 5000, "currency": "EUR"}},
                {"id": "uuid-b", "handle": "free", "name": "Free",
                 "maxBounty": {"value": 0}},
            ],
            "maxCount": 2,
        }
    })
    programs = list(Intigriti(token="t", cache=cache).iter_programs())
    assert [p.handle for p in programs] == ["paid"]
    assert programs[0].reward_ceiling == 5000.0


def test_yeswehack_scope_splits_in_and_out():
    cache = _FakeCache({
        "programs/paid": {
            "title": "Paid", "bounty": True, "bounty_reward_max": 10000,
            "scopes": [
                {"scope": "api.example.com", "scope_type": "api",
                 "asset_value": "HIGH"},
            ],
        },
    })
    detail = YesWeHack(token="t", cache=cache).program_detail("paid")
    assert [a.identifier for a in detail.assets] == ["api.example.com"]
    assert detail.program.reward_ceiling == 10000.0