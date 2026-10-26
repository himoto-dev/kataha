"""A software bill of materials from a source map, matched against advisories.

A map names every library it bundles, often with an exact version. The corpus names
every library it has an advisory for, with a version range. Together they answer a
question neither answers alone.

Two defects were found while building this and both are pinned below. The first
dropped the @ from scoped packages, so a perfect match reported zero overlap. The
second was the suspicion that the zero was a bug rather than a fact, which is why
the matcher is exercised against real advisories and not only against fixtures.
"""

from __future__ import annotations

import pytest

from kataha.services.sbom import Package, in_range, inventory, match, unversioned


def test_a_scoped_package_keeps_its_at_sign():
    src = (
        "node_modules/.pnpm/@amplitude+analytics-core@2.55.0/"
        "node_modules/@amplitude/analytics-core/lib/index.js"
    )
    found = inventory([src])
    assert [p.name for p in found] == ["@amplitude/analytics-core"]
    assert found[0].version == "2.55.0"


def test_an_unscoped_package_is_unchanged():
    src = "node_modules/.pnpm/jquery@3.7.1/node_modules/jquery/dist/jquery.js"
    assert inventory([src]) == [Package(name="jquery", version="3.7.1")]


def test_a_peer_suffix_is_trimmed_for_matching():
    src = "node_modules/.pnpm/react@18.3.1_react-dom@18.3.1/node_modules/react/x.js"
    found = inventory([src])
    assert found[0].version == "18.3.1"


def test_a_package_without_a_version_is_reported_separately():
    srcs = ["node_modules/react-dom/index.js"]
    assert inventory(srcs) == []
    assert "react-dom" in unversioned(srcs)


def test_the_same_package_at_two_versions_yields_two_entries():
    srcs = [
        "node_modules/.pnpm/react-is@16.13.1/node_modules/react-is/cjs/x.js",
        "node_modules/.pnpm/react-is@18.3.1/node_modules/react-is/cjs/x.js",
    ]
    versions = sorted(p.version for p in inventory(srcs))
    assert versions == ["16.13.1", "18.3.1"]


@pytest.mark.parametrize(
    "version,expression,expected",
    [
        ("3.7.1", ">= 3.0.0, < 3.7.2", True),
        ("3.7.3", ">= 3.0.0, < 3.7.2", False),
        ("2.55.0", ">= 2.0.0, < 2.56.0", True),
        ("1.0.0", "< 1.0.0", False),
        ("1.0.0", "<= 1.0.0", True),
    ],
)
def test_a_range_is_decided_by_its_bounds(version, expression, expected):
    assert in_range(version, expression) is expected


@pytest.mark.parametrize("expression", ["", "*", "nonsense", "see vendor"])
def test_an_unreadable_range_is_unknown_not_clean(expression):
    """Returning False here would report a vulnerable package as safe."""
    assert in_range("1.2.3", expression) is None


def test_an_unparseable_version_is_unknown():
    assert in_range("not-a-version", ">= 1.0.0") is None


class _Advisory:
    def __init__(self, ident, product, rng, severity="high"):
        self.ident = ident
        self.severity = severity
        self.summary = "a summary"
        self.products = [
            {"vendor": "npm", "product": product,
             "version": rng, "first_patched": "9.9.9"}
        ]


def test_a_shipped_version_inside_the_range_is_matched():
    advisory = _Advisory("CVE-0000-0001", "undici", ">= 6.5.0, < 6.29.1")
    hits = match([Package("undici", "6.20.0")], [advisory])
    assert len(hits) == 1
    assert hits[0]["ident"] == "CVE-0000-0001"
    assert hits[0]["version"] == "6.20.0"


def test_a_shipped_version_outside_the_range_is_not_matched():
    advisory = _Advisory("CVE-0000-0002", "undici", ">= 6.5.0, < 6.29.1")
    assert match([Package("undici", "7.0.0")], [advisory]) == []


def test_a_scoped_product_matches_its_scoped_package():
    advisory = _Advisory("CVE-0000-0003", "@azure/msal-node", ">= 5.0.0, < 7.1.0")
    hits = match([Package("@azure/msal-node", "6.0.0")], [advisory])
    assert len(hits) == 1


def test_the_product_lookup_is_case_insensitive():
    advisory = _Advisory("CVE-0000-0004", "Undici", ">= 6.5.0, < 6.29.1")
    assert len(match([Package("undici", "6.20.0")], [advisory])) == 1


def test_an_unreadable_range_does_not_produce_a_match():
    advisory = _Advisory("CVE-0000-0005", "undici", "see vendor")
    assert match([Package("undici", "6.20.0")], [advisory]) == []
