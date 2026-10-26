"""The matcher, exercised against the real corpus rather than a fixture.

A zero from a matcher that cannot match anything looks exactly like a clean
estate. The SBOM sweep reported zero advisories for 118 shipped packages, and
the only way to tell that apart from a broken matcher was to build a version at
a real advisory's own lower bound and ask for it back.

Against forty real advisories the answer was thirty-nine. The one miss was a
prerelease bound, which this module records as unreadable rather than guessing.
"""

from __future__ import annotations

import os

import pytest

from kataha.services.sbom import Package, match

CORPUS = "state/cve.db"


@pytest.mark.skipif(not os.path.exists(CORPUS), reason="corpus not present")
def test_a_real_advisory_is_found_from_its_own_lower_bound():
    from kataha.adapters.store.sqlite_cve import SqliteCveStore

    store = SqliteCveStore(CORPUS)
    try:
        advisories = [a for a in store.iter_all(limit=600) if a.products]
    finally:
        store.close()

    exercised = 0
    for advisory in advisories:
        for product in advisory.products or []:
            name = str((product or {}).get("product") or "")
            rng = str((product or {}).get("version") or "")
            if not name or ">= " not in rng:
                continue
            lower = rng.split(">=")[1].split(",")[0].strip()
            lower = lower.strip("<>= ")
            if not lower or not lower[0].isdigit():
                continue
            exercised += 1
            hits = match([Package(name, lower)], [advisory])
            assert hits, advisory.ident + " " + name + " " + lower
            if exercised >= 12:
                return
    if exercised == 0:
        pytest.skip("no advisory with a lower bound in the sampled corpus")
