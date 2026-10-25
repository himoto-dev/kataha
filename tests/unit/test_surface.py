"""The surface measurement decides what the engine is allowed to claim.

Counting a mobile binary as surface inflates the denominator and makes coverage look
better than it is, so assets are split into probeable and unreachable.
"""

from __future__ import annotations

from kataha.core.models import Severity
from kataha.ports.platform import Asset, Program, ProgramDetail
from kataha.services.surface import measure, report


class _Platform:
    name = "fake"

    def __init__(self, programs, details, raises=()):
        self.programs = programs
        self.details = details
        self.raises = raises

    def iter_programs(self, page_size=None, limit=None, bounty_only=True):
        yield from self.programs

    def program_detail(self, handle, offline=False):
        if handle in self.raises:
            from kataha.core.errors import AdapterError

            raise AdapterError("needs acceptance before its scope is visible")
        return self.details[handle]


def _program(handle, paying=True):
    return Program(platform="fake", handle=handle, name=handle, currency="EUR",
                   offers_bounty=paying)


def _detail(handle, kinds, policy=""):
    assets = [
        Asset(platform="fake", handle=handle, identifier="a" + str(i),
              asset_type=kind, bounty_eligible=True, max_severity=Severity.INFO)
        for i, kind in enumerate(kinds)
    ]
    program = Program(platform="fake", handle=handle, name=handle, currency="EUR",
                      offers_bounty=True, policy=policy)
    return ProgramDetail(program=program, assets=assets, exclusions=["x"])


def test_a_mobile_asset_is_surface_but_not_probeable():
    p = _Platform([_program("p")], {"p": _detail("p", ["url", "mobile", "hardware"])})
    s = measure(p, limit=5)
    assert s.assets == 3
    assert s.probeable == 1
    assert s.unreachable == 2


def test_a_wildcard_and_an_api_are_both_probeable():
    p = _Platform([_program("p")], {"p": _detail("p", ["wildcard", "api", "cidr"])})
    s = measure(p, limit=5)
    assert s.probeable == 3


def test_an_acceptance_failure_is_counted_separately_from_an_error():
    """"You must be accepted" is an access boundary, not a broken adapter."""
    p = _Platform([_program("a"), _program("b")], {"a": _detail("a", ["url"])},
                  raises={"b"})
    s = measure(p, limit=5)
    assert s.detail_ok == 1
    assert s.detail_failed == 1
    assert s.errors["acceptance_required"] == 1


def test_non_paying_programmes_are_skipped_by_default():
    p = _Platform([_program("paid"), _program("free", paying=False)],
                  {"paid": _detail("paid", ["url"])})
    s = measure(p, limit=5)
    assert s.programs == 2
    assert s.paying == 1
    assert s.detail_ok == 1


def test_the_limit_bounds_how_many_programmes_are_opened():
    programs = [_program("p" + str(i)) for i in range(10)]
    details = {p.handle: _detail(p.handle, ["url"]) for p in programs}
    s = measure(_Platform(programs, details), limit=3)
    assert s.detail_ok == 3


def test_the_report_totals_every_platform():
    a = measure(_Platform([_program("p")], {"p": _detail("p", ["url"])}), limit=5)
    b = measure(_Platform([_program("q")], {"q": _detail("q", ["mobile"])}), limit=5)
    data = report([a, b])
    assert data["total"]["assets"] == 2
    assert data["total"]["probeable"] == 1
    assert data["total"]["unreachable"] == 1
