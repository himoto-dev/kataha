"""Programmes a sweep must not touch, as data rather than as prose.

MEASUREMENT.md recorded, in an early round, that VFS Global and EZVIZ forbid
automated scanners. Thirty rounds later a sweep loaded 54 YesWeHack programmes
wholesale and probed 366 hosts, including 39 scopes belonging to those two.
Nothing in the pipeline, the scope loader or the probe script could read a
sentence in a document, so the exclusion did not exist as far as the code was
concerned.

This module is that sentence in the only form a sweep can be made to obey.
"""

from __future__ import annotations

from dataclasses import dataclass

@dataclass(frozen=True)
class Exclusion:
    """A programme a sweep must skip, and why."""

    programme: str
    reason: str
    evidence: str

#: Matched by substring against the programme slug, so one entry covers every
#: spelling a platform uses for the same customer.
EXCLUSIONS: tuple[Exclusion, ...] = (
    Exclusion(
        programme="vfs-global",
        reason="policy forbids automated scanners",
        evidence="programme policy read in an early round; MEASUREMENT.md records the decision, "
                 "and round 146 records that 26 scopes were swept anyway",
    ),
    Exclusion(
        programme="ezviz",
        reason="policy forbids automated scanners",
        evidence="programme policy read in an early round; round 146 records that 13 scopes "
                 "were swept anyway",
    ),
)

def exclusion_for(programme: str) -> Exclusion | None:
    """The exclusion covering this programme, or None.

    None means no exclusion is recorded. It does not mean the policy was read --
    the two states this project keeps conflating, kept separate here by name.
    """
    needle = (programme or "").lower()
    for ex in EXCLUSIONS:
        if ex.programme in needle:
            return ex
    return None

def is_excluded(programme: str) -> bool:
    return exclusion_for(programme) is not None

def filter_excluded(rows, key="program"):
    """Drop rows whose programme is excluded. Returns (kept, dropped)."""
    kept, dropped = [], []
    for row in rows:
        name = row.get(key, "") if isinstance(row, dict) else getattr(row, key, "")
        ex = exclusion_for(name)
        (dropped if ex else kept).append(row)
    return kept, dropped
