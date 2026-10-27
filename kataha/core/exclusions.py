"""Programmes a sweep must not touch, as data rather than as prose.

MEASUREMENT.md recorded, in an early round, that VFS Global and EZVIZ forbid
automated scanners. Thirty rounds later a sweep loaded 54 YesWeHack programmes
wholesale and probed 366 hosts, including scopes belonging to those two.
Nothing in the pipeline, the scope loader or the probe script could read a
sentence in a document, so the exclusion did not exist as far as the code was
concerned.

Round 147 turned the sentence into this module. Round 1 of phase 2 then probed
www.ezviz.com anyway, because the module existed and no sweep called it.
Existing was not enough; it has to be called, so HOSTS below is the form sweeps
should import instead of carrying their own list.
"""

from __future__ import annotations

from dataclasses import dataclass

@dataclass(frozen=True)
class Exclusion:
    """A programme a sweep must skip, and why."""

    programme: str
    reason: str
    evidence: str
    #: Hostname fragments that identify the programme when only a host is known.
    host_fragments: tuple[str, ...] = ()

EXCLUSIONS: tuple[Exclusion, ...] = (
    Exclusion(
        programme="vfs-global",
        reason="policy forbids automated scanners",
        evidence="programme policy read in an early round; rounds 146 and 147 record that "
                 "26 scopes were swept anyway",
        host_fragments=("vfsglobal", "vfsevisa", "vfsvisaonline", "onevasco",
                        "directverify", "docswallet", "tasheer", "mioot"),
    ),
    Exclusion(
        programme="ezviz",
        reason="policy forbids automated scanners",
        evidence="programme policy read in an early round; rounds 146, 147 and phase-2 round 1 "
                 "each record a sweep that touched it anyway",
        host_fragments=("ezviz", "ys7.com", "ezvizlife"),
    ),
)

def exclusion_for(programme: str) -> Exclusion | None:
    """The exclusion covering this programme, or None.

    None means no exclusion is recorded. It does not mean the policy was read.
    """
    needle = (programme or "").lower()
    for ex in EXCLUSIONS:
        if ex.programme in needle:
            return ex
    return None

def excluded_host(host: str) -> Exclusion | None:
    """The exclusion covering this hostname, or None.

    A sweep that starts from a list of hosts has no programme attached, which is
    how www.ezviz.com was probed three times. This is the check for that case.
    """
    needle = (host or "").lower()
    for ex in EXCLUSIONS:
        for frag in ex.host_fragments:
            if frag in needle:
                return ex
    return None

def is_excluded(programme: str) -> bool:
    return exclusion_for(programme) is not None

def filter_excluded(rows, key="program"):
    """Drop rows whose programme or host is excluded. Returns (kept, dropped)."""
    kept, dropped = [], []
    for row in rows:
        if isinstance(row, dict):
            name, host = row.get(key, ""), row.get("scope", "")
        else:
            name, host = getattr(row, key, ""), getattr(row, "scope", "")
        (dropped if (exclusion_for(name) or excluded_host(name)
                     or excluded_host(str(host))) else kept).append(row)
    return kept, dropped

def hosts_for_sweep(hosts):
    """Strip excluded hosts from a list. The function every sweep should use."""
    return [h for h in hosts if excluded_host(h) is None]
