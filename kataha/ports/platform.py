"""Bounty platform port.

Platforms are an input adapter: they answer "where could this be sold, and what
does that program refuse". They never influence what we look for.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, Protocol

from kataha.core.models import Severity


@dataclass
class Program:
    platform: str
    handle: str
    name: str = ""
    currency: str = "USD"
    offers_bounty: bool = False
    max_severity: Severity = Severity.INFO
    # The ceiling we can actually claim, not the headline number.
    reward_ceiling: float | None = None
    url: str = ""
    # Everything below decides whether a programme is worth approaching and
    # whether automated work is allowed at all. They come from the same API call,
    # so there is no reason to leave them behind.
    policy: str = ""
    started_accepting_at: str = ""
    gold_standard_safe_harbor: bool = False
    open_scope: bool = False
    valid_reports: int = 0
    state: str = ""
    submission_state: str = ""


@dataclass
class Asset:
    platform: str
    handle: str
    identifier: str
    asset_type: str = ""
    bounty_eligible: bool = False
    submission_eligible: bool = True
    max_severity: Severity = Severity.INFO
    instruction: str = ""


@dataclass
class ProgramDetail:
    program: Program
    assets: list[Asset] = field(default_factory=list)
    exclusions: list[str] = field(default_factory=list)


class BountyPlatform(Protocol):
    name: str

    def iter_programs(self, offline: bool = False) -> Iterator[Program]: ...

    def program_detail(self, handle: str, offline: bool = False) -> ProgramDetail: ...
