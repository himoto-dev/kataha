"""A platform that cannot list has not told you it is empty.

YesWeHack's token expired and api.yeswehack.com answered 401. collect() caught the
exception and returned an empty list, which the sweep reported as a platform with no
assets. That is an authentication failure wearing the shape of a small scope, and it
is the same mistake this project has now corrected fifteen times in other people's
software.
"""

from __future__ import annotations

import pytest

from kataha.core.errors import AdapterError
from kataha.services.surface import collect


class _Expired:
    name = "expired"

    def iter_programs(self, limit=None, bounty_only=True):
        raise AdapterError("HTTP 401 for https://api.example.com/programs")


class _Empty:
    name = "empty"

    def iter_programs(self, limit=None, bounty_only=True):
        return iter(())


class _Working:
    name = "working"

    def iter_programs(self, limit=None, bounty_only=True):
        from kataha.core.models import Severity
        from kataha.ports.platform import Program

        yield Program(platform="working", handle="p", name="p", currency="EUR",
                      offers_bounty=True, max_severity=Severity.INFO)

    def program_detail(self, handle, offline=False):
        from kataha.core.models import Severity
        from kataha.ports.platform import Asset, Program, ProgramDetail

        program = Program(platform="working", handle=handle, name=handle,
                          currency="EUR", offers_bounty=True,
                          max_severity=Severity.INFO)
        assets = [Asset(platform="working", handle=handle, identifier="a.example.com",
                        asset_type="url", bounty_eligible=True,
                        max_severity=Severity.INFO)]
        return ProgramDetail(program=program, assets=assets, exclusions=[])


def test_an_expired_credential_raises_instead_of_reporting_an_empty_scope():
    with pytest.raises(AdapterError):
        collect(_Expired(), limit=4)


def test_a_genuinely_empty_platform_returns_nothing_without_raising():
    assert collect(_Empty(), limit=4) == []


def test_a_working_platform_still_collects():
    items = collect(_Working(), limit=4)
    assert [i.identifier for i in items] == ["a.example.com"]
