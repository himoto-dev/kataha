"""Measure the surface a platform actually exposes to a scanner.

The point of this module is to answer one question with a number: how many targets
can this engine legitimately touch right now? Without that number every later claim
is unfalsifiable, and the previous goal ended with 143 assets probed and nothing
found because nobody had measured what those 143 assets were.

Assets are classified by whether an HTTP-and-DNS engine can act on them at all. A
mobile binary, a piece of hardware and an executable download are all in scope for a
programme and none of them is reachable by the scanner, so counting them as surface
inflates the denominator and hides the real coverage.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from kataha.core.errors import AdapterError, ConfigError
from kataha.services.survey import hosts_of

# Reachable by the HTTP/DNS engine.
PROBEABLE = frozenset({"url", "wildcard", "api", "cidr"})
# In scope, but the engine has no way in.
UNREACHABLE = frozenset({
    "mobile", "hardware", "source_code", "google_play_app_id",
    "apple_store_app_id", "downloadable_executables", "other",
})


@dataclass
class PlatformSurface:
    platform: str
    programs: int = 0
    paying: int = 0
    detail_ok: int = 0
    detail_failed: int = 0
    assets: int = 0
    exclusions: int = 0
    probeable: int = 0
    unreachable: int = 0
    with_policy: int = 0
    types: Counter = field(default_factory=Counter)
    errors: Counter = field(default_factory=Counter)

    @property
    def error(self) -> str:
        return self.errors.most_common(1)[0][0] if self.errors else ""


def measure(platform, limit: int = 40, bounty_only: bool = True) -> PlatformSurface:
    """Walk one platform and count what a scanner could actually reach."""
    out = PlatformSurface(platform=platform.name)
    try:
        # Adapters differ in what they accept: HackerOne pages by page_size,
        # Intigriti by limit, Bugcrowd by neither. Ask in order of preference
        # rather than hard-coding one platform's signature.
        programs = []
        for kwargs in ({"page_size": 100}, {"limit": 500}, {}):
            try:
                programs = list(platform.iter_programs(**kwargs))
                break
            except TypeError:
                continue
    except (ConfigError, AdapterError) as exc:
        out.errors[type(exc).__name__ + ": " + str(exc)[:80]] += 1
        return out
    except Exception as exc:
        out.errors[type(exc).__name__ + ": " + str(exc)[:80]] += 1
        return out

    out.programs = len(programs)
    paying = [p for p in programs if p.offers_bounty] if bounty_only else programs
    out.paying = len(paying)

    for program in paying[:limit]:
        try:
            detail = platform.program_detail(program.handle)
        except AdapterError as exc:
            out.detail_failed += 1
            # Acceptance-required is an access boundary, not a failure, and it is
            # worth counting separately: those programmes are reachable later.
            message = str(exc)
            key = "acceptance_required" if "acceptance" in message else "adapter_error"
            out.errors[key] += 1
            continue
        except Exception as exc:
            out.detail_failed += 1
            out.errors[type(exc).__name__] += 1
            continue
        out.detail_ok += 1
        out.assets += len(detail.assets)
        out.exclusions += len(detail.exclusions)
        if detail.program.policy:
            out.with_policy += 1
        for asset in detail.assets:
            kind = (asset.asset_type or "other").lower()
            out.types[kind] += 1
            if kind in PROBEABLE:
                out.probeable += 1
            else:
                out.unreachable += 1
    return out


def report(surfaces: list[PlatformSurface]) -> dict:
    total = PlatformSurface(platform="all")
    for s in surfaces:
        for attr in ("programs", "paying", "detail_ok", "detail_failed",
                     "assets", "exclusions", "probeable", "unreachable", "with_policy"):
            setattr(total, attr, getattr(total, attr) + getattr(s, attr))
        total.types.update(s.types)
        total.errors.update(s.errors)
    return {
        "platforms": [
            {
                "platform": s.platform,
                "programs": s.programs,
                "paying": s.paying,
                "detail_ok": s.detail_ok,
                "detail_failed": s.detail_failed,
                "assets": s.assets,
                "probeable": s.probeable,
                "unreachable": s.unreachable,
                "exclusions": s.exclusions,
                "with_policy": s.with_policy,
                "types": dict(s.types.most_common(10)),
                "errors": dict(s.errors),
            }
            for s in surfaces
        ],
        "total": {
            "platforms": len([s for s in surfaces if not s.error]),
            "programs": total.programs,
            "paying": total.paying,
            "detail_ok": total.detail_ok,
            "assets": total.assets,
            "probeable": total.probeable,
            "unreachable": total.unreachable,
            "exclusions": total.exclusions,
            "with_policy": total.with_policy,
        },
    }


@dataclass
class Collected:
    platform: str
    program: str
    identifier: str
    asset_type: str
    bounty_eligible: bool
    policy: str


def collect(platform, limit: int = 40, bounty_only: bool = True,
            offset: int = 0) -> list[Collected]:
    """Every probeable asset a platform exposes, with its programme policy.

    Kept separate from measure() so the survey can act on the same inventory the
    counts came from, instead of walking the platform a second time and possibly
    getting a different answer.

    offset advances through the programme list. Without it a sweep always opens the
    same first N programmes, so once their hosts are on record every further sweep
    reports zero work done while the rest of the platform stays unvisited -- which
    is exactly what happened between rounds twenty-three and twenty-four.
    """
    out: list[Collected] = []
    programs = []
    for kwargs in ({"page_size": 100}, {"limit": 500}, {}):
        try:
            programs = list(platform.iter_programs(**kwargs))
            break
        except TypeError:
            continue
    # A failure to list programmes is not an empty programme list. YesWeHack
    # answered 401 with an expired token and collect() returned [], which the
    # sweep reported as "no assets here" -- an auth failure wearing the shape of
    # an empty scope. That exception propagates now.

    paying = [p for p in programs if p.offers_bounty] if bounty_only else programs
    for program in paying[offset:offset + limit]:
        try:
            detail = platform.program_detail(program.handle)
        except Exception:
            continue
        policy = detail.program.policy or ""
        for asset in detail.assets:
            kind = (asset.asset_type or "other").lower()
            if kind not in PROBEABLE:
                continue
            # The type label is the programme's opinion; the identifier is the fact.
            # Programmes list hardware and firmware as if they were web assets, and
            # an adapter that defaults unknown types to "url" lets "Firmware: Mali
            # Command Stream Frontend" into a list of things to send HTTP to.
            hosts = hosts_of(asset.identifier)
            if not hosts:
                continue
            # One row can name several hosts. Expanding here keeps every later count
            # per-host, so "3 hosts" is three rows rather than one unresolvable
            # string that a DNS failure would report as a dead asset.
            for one in hosts:
                out.append(
                    Collected(
                        platform=platform.name,
                        program=program.handle,
                        identifier=one,
                        asset_type=kind,
                        bounty_eligible=bool(asset.bounty_eligible),
                        policy=policy,
                    )
                )
    return out
