"""Analog service tests.

The service's contract: given advisories that carry patterns and fix diffs, emit
falsifiable hypotheses pointing at sibling paths, ordered by score. Everything
here runs without network or disk.
"""

from __future__ import annotations

from kataha.core.models import Advisory, FixCommit
from kataha.services.analog import build_targets, rank_by_sellability


def _adv(ident, pattern, score=1.4, repo="o/r", sha="abc123", refs=None, products=None):
    return Advisory(
        ident=ident,
        summary="synthetic",
        patterns=[(pattern, score)],
        fix_commits=[FixCommit(repo=repo, sha=sha, tagged=True)] if sha else [],
        refs=refs or [],
        products=products or [],
    )


def test_single_advisory_with_blob_path_produces_directory_target():
    adv = _adv(
        "CVE-2026-0001",
        "sibling_omission",
        refs=[{"url": "https://github.com/o/r/blob/main/src/net/ws.c", "tags": []}],
    )
    targets, stats = build_targets([adv], "o/r")
    assert stats.advisories_scanned == 1
    assert stats.targets_created >= 1
    assert any(t.path == "src/net" for t in targets)
    assert all(t.repo == "o/r" for t in targets)


def test_hypothesis_is_falsifiable_and_names_the_pattern():
    adv = _adv(
        "CVE-2026-0002",
        "boundary_missing",
        refs=[{"url": "https://github.com/o/r/blob/main/lib/parse.c", "tags": []}],
    )
    targets, _ = build_targets([adv], "o/r")
    top = targets[0]
    assert "boundary_missing" in top.hypothesis or "Length" in top.hypothesis
    assert top.evidence
    assert top.source_cves == ["CVE-2026-0002"]


def test_no_fix_diff_falls_back_to_repo_wide_hypothesis():
    adv = _adv("CVE-2026-0003", "authz_gap", sha="")
    targets, _ = build_targets([adv], "o/r")
    assert len(targets) == 1
    assert targets[0].path is None
    assert "authz_gap" in targets[0].hypothesis or "Authorization" in targets[0].hypothesis


def test_repo_paths_filter_drops_hypotheses_about_absent_directories():
    adv = _adv(
        "CVE-2026-0004",
        "sibling_omission",
        refs=[{"url": "https://github.com/o/r/blob/main/drivers/block/x.c", "tags": []}],
    )
    targets, stats = build_targets([adv], "o/r", repo_paths={"src/app/main.c"})
    assert stats.targets_skipped >= 1
    assert all(t.path is None or t.path in {"drivers/block"} for t in targets)


def test_scores_are_ordered_descending():
    advs = [
        _adv("CVE-A", "sibling_omission",
             refs=[{"url": "https://github.com/o/r/blob/main/src/a.c", "tags": []}]),
        _adv("CVE-B", "sibling_omission",
             refs=[{"url": "https://github.com/o/r/blob/main/src/b.c", "tags": []}]),
    ]
    targets, _ = build_targets(advs, "o/r")
    scores = [t.score for t in targets]
    assert scores == sorted(scores, reverse=True)


def test_unknown_pattern_is_ignored_rather_than_crashing():
    adv = Advisory(ident="CVE-X", patterns=[("not_a_pattern", 3.0)])
    targets, stats = build_targets([adv], "o/r")
    assert targets == []
    assert stats.advisories_scanned == 1


def test_below_min_score_is_filtered():
    adv = _adv("CVE-LOW", "default_danger", score=0.2)
    targets, _ = build_targets([adv], "o/r", min_score=1.0)
    assert targets == []


def test_rank_by_sellability_reorders_by_weight():
    a = _adv("C1", "spec_divergence",
             refs=[{"url": "https://github.com/o/r/blob/main/x/a.c", "tags": []}])
    b = _adv("C2", "authz_gap",
             refs=[{"url": "https://github.com/o/r/blob/main/x/b.c", "tags": []}])
    targets, _ = build_targets([a, b], "o/r")
    ranked = rank_by_sellability(targets, {"authz_gap": 10.0, "spec_divergence": 0.1})
    assert ranked[0].pattern == "authz_gap"
