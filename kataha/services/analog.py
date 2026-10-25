"""Turn the advisory corpus into ranked places to look.

This is the mechanism YG asked for: collect what has broken before, then aim at
the same shape somewhere nobody has fixed yet.

The chain is:

    advisory -> pattern -> fix commit -> changed paths -> sibling paths

The last step is where every finding in this project came from. A fix touched one
file; the sibling was not touched. So for a target repository we emit a hypothesis
per (pattern, path) pair, written so it can be falsified.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from kataha.core.models import Advisory, AnalogTarget
from kataha.core.taxonomy import PATTERNS


@dataclass
class AnalogStats:
    advisories_scanned: int = 0
    pattern_hits: int = 0
    targets_created: int = 0
    targets_skipped: int = 0


def _dir_of(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def CVES_JOIN(idents: list[str]) -> str:
    """Render advisory ids for prose. Kept here so briefs read uniformly."""
    return ", ".join(idents)


def _paths_from_advisory(adv: Advisory) -> list[str]:
    """Paths a fix touched, as far as the advisory record tells us.

    Advisories rarely list paths. We harvest blob URLs from references and, when a
    commit is known but no path is, fall back to the package name as a directory
    hint -- which is crude but keeps the hypothesis actionable.
    """
    out: list[str] = []
    for ref in adv.refs:
        url = (ref.get("url") or "") if isinstance(ref, dict) else str(ref)
        marker = "/blob/"
        if marker in url:
            tail = url.split(marker, 1)[1]
            parts = tail.split("/", 1)
            if len(parts) == 2:
                out.append(parts[1].split("#", 1)[0])
    if not out and adv.fix_commits:
        for product in adv.products:
            name = (product.get("product") or "").strip()
            if name:
                out.append(name.replace(".", "/"))
    return out


def build_targets(
    advisories: list[Advisory],
    repo: str,
    repo_paths: set[str] | None = None,
    min_score: float = 1.0,
    max_per_pattern: int = 20,
) -> tuple[list[AnalogTarget], AnalogStats]:
    """Generate analog targets for one repository.

    When repo_paths is supplied, only hypotheses pointing at paths that exist are
    kept, so the brief stays actionable instead of aspirational.
    """
    stats = AnalogStats()
    by_pattern: dict[str, list[Advisory]] = defaultdict(list)
    for adv in advisories:
        stats.advisories_scanned += 1
        for key, score in adv.patterns:
            if score >= min_score and key in PATTERNS:
                by_pattern[key].append(adv)
                stats.pattern_hits += 1

    targets: list[AnalogTarget] = []
    for pattern_key, advs in by_pattern.items():
        pattern = PATTERNS[pattern_key]
        dir_hits: dict[str, list[Advisory]] = defaultdict(list)
        for adv in advs:
            for changed in _paths_from_advisory(adv):
                d = _dir_of(changed)
                if d:
                    dir_hits[d].append(adv)

        for directory, supporting in sorted(
            dir_hits.items(), key=lambda kv: -len(kv[1])
        )[:max_per_pattern]:
            if repo_paths is not None and not any(
                p.startswith(directory) for p in repo_paths
            ):
                stats.targets_skipped += 1
                continue
            cves = sorted({a.ident for a in supporting})
            hypothesis = (
                f"{pattern.name}: {pattern.observable} "
                f"Look in {directory} for the check added by "
                f"{CVES_JOIN(cves[:3])} and confirm whether every "
                f"parallel path in it performs the same check."
            )
            targets.append(
                AnalogTarget(
                    pattern=pattern_key,
                    repo=repo,
                    path=directory,
                    hypothesis=hypothesis,
                    evidence=pattern.traversal,
                    source_cves=cves,
                    score=round(pattern.weight * len(supporting), 3),
                )
            )
            stats.targets_created += 1

        if not dir_hits and advs:
            cves = sorted({a.ident for a in advs})
            targets.append(
                AnalogTarget(
                    pattern=pattern_key,
                    repo=repo,
                    path=None,
                    hypothesis=(
                        f"{pattern.name}: {pattern.observable} "
                        f"No fix diff available for {CVES_JOIN(cves[:3])}; "
                        f"apply the traversal directly: {pattern.traversal}"
                    ),
                    evidence=pattern.traversal,
                    source_cves=cves,
                    score=round(pattern.weight, 3),
                )
            )
            stats.targets_created += 1

    targets.sort(key=lambda t: -t.score)
    return targets, stats


def rank_by_sellability(
    targets: list[AnalogTarget], weight_by_pattern: dict[str, float]
) -> list[AnalogTarget]:
    """Reorder by how much a programme is likely to pay for the class.

    Kept separate from generation so the ranking policy can change without
    touching the corpus logic.
    """
    return sorted(
        targets,
        key=lambda t: (-(t.score * weight_by_pattern.get(t.pattern, 1.0)), -t.score),
    )