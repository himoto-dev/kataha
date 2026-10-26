"""A sweep that cannot advance reports zero work forever.

Between rounds twenty-three and twenty-four the disclosure sweep returned
"hosts 0, checks 0" twice: collect() always opened the same first N programmes, so
once their hosts were on record every later sweep found nothing new to do while the
rest of the platform stayed unvisited. Walking the list is what makes the denominator
grow.
"""

from __future__ import annotations

from kataha.core.models import Severity
from kataha.ports.platform import Asset, Program, ProgramDetail
from kataha.services.surface import collect


class _Many:
    name = "many"

    def __init__(self, count: int) -> None:
        self.count = count

    def iter_programs(self, limit=None, bounty_only=True):
        for i in range(self.count):
            yield Program(platform="many", handle="p" + str(i), name="p" + str(i),
                          currency="EUR", offers_bounty=True,
                          max_severity=Severity.INFO)

    def program_detail(self, handle, offline=False):
        program = Program(platform="many", handle=handle, name=handle, currency="EUR",
                          offers_bounty=True, max_severity=Severity.INFO)
        assets = [Asset(platform="many", handle=handle,
                        identifier=handle + ".example.com", asset_type="url",
                        bounty_eligible=True, max_severity=Severity.INFO)]
        return ProgramDetail(program=program, assets=assets, exclusions=[])


def test_the_first_window_is_the_first_programmes():
    items = collect(_Many(10), limit=3)
    assert [i.program for i in items] == ["p0", "p1", "p2"]


def test_an_offset_walks_past_them():
    items = collect(_Many(10), limit=3, offset=3)
    assert [i.program for i in items] == ["p3", "p4", "p5"]


def test_an_offset_past_the_end_returns_nothing_rather_than_wrapping():
    assert collect(_Many(4), limit=3, offset=9) == []


def test_successive_windows_do_not_overlap():
    first = {i.program for i in collect(_Many(10), limit=4, offset=0)}
    second = {i.program for i in collect(_Many(10), limit=4, offset=4)}
    assert first & second == set()
    assert len(first) == 4 and len(second) == 4
