"""Ingest advisories, classify them, and persist the corpus.

Orchestration only: the feed fetches, the store persists, this decides what is
worth keeping and what the corpus looks like afterwards.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from kataha.core.models import Advisory
from kataha.core.taxonomy import classify


@dataclass
class TriageStats:
    seen: int = 0
    stored: int = 0
    classified: int = 0
    with_fix_commit: int = 0
    pattern_hits: int = 0
    skipped_no_ident: int = 0
    by_pattern: dict[str, int] = field(default_factory=dict)

    def summary(self) -> str:
        top = ", ".join(
            f"{k}:{v}" for k, v in sorted(self.by_pattern.items(), key=lambda kv: -kv[1])[:5]
        )
        return (
            f"seen={self.seen} stored={self.stored} classified={self.classified} "
            f"with_fix={self.with_fix_commit} hits={self.pattern_hits}"
            + (f" top=[{top}]" if top else "")
        )


def ingest(advisories, store, verbose: bool = False) -> TriageStats:
    """Classify and persist a stream of advisories.

    Classification combines CWE evidence with advisory prose; see
    kataha.core.taxonomy.classify for why both are needed.
    """
    stats = TriageStats()
    for adv in advisories:
        stats.seen += 1
        if not adv.ident:
            stats.skipped_no_ident += 1
            continue
        scored = classify(adv.cwes, adv.summary)
        adv.patterns = scored
        store.upsert(adv)
        store.set_patterns(adv.ident, scored)
        stats.stored += 1
        if scored:
            stats.classified += 1
            stats.pattern_hits += len(scored)
            for key, _ in scored:
                stats.by_pattern[key] = stats.by_pattern.get(key, 0) + 1
        if adv.has_fix:
            stats.with_fix_commit += 1
        if verbose and scored:
            top = ", ".join(f"{k}:{s}" for k, s in scored[:3])
            print(f"  {adv.ident:<18} {top}")
    _commit(store)
    return stats


def classify_only(advisories) -> list[Advisory]:
    """Classify without persisting. Used by tests and dry runs."""
    out: list[Advisory] = []
    for adv in advisories:
        adv.patterns = classify(adv.cwes, adv.summary)
        out.append(adv)
    return out


def _commit(store) -> None:
    conn = getattr(store, "conn", None)
    if conn is not None:
        conn.commit()