"""Withdrawing an unfixed claim when the current release is already patched."""

from __future__ import annotations

from kataha.adapters.registry.json_registry import Release
from kataha.core.models import Advisory, Severity
from kataha.services.versions import (
    UnfixedProduct,
    collect,
    confirm_with_registry,
    is_mirror,
    unfixed_products,
)


def _adv(summary, products):
    return Advisory(ident="CVE-2026-9", summary=summary, severity=Severity.HIGH, products=products)


def test_a_duplicate_advisory_reports_nothing():
    """mistune was reported unfixed while its real advisory shipped a fix."""
    adv = _adv("Duplicate Advisory: Mistune: Path Traversal", [{
        "vendor": "pip", "product": "mistune", "version": "< 3.3.0",
        "first_patched": None, "vulnerable": True,
    }])
    assert is_mirror(adv) is True
    assert unfixed_products(adv) == []


def test_a_normal_advisory_is_not_a_mirror():
    assert is_mirror(_adv("Mistune: Path Traversal", [])) is False


def test_a_range_with_a_patched_sibling_is_marked_backport_gap():
    """Nuxt patched 4.x and declined to backport to the EOL 3.x line."""
    adv = _adv("Nuxt: route rules skipped", [
        {"vendor": "npm", "product": "nuxt", "version": ">= 4.0.0, < 4.6.2",
         "first_patched": "4.6.2", "vulnerable": True},
        {"vendor": "npm", "product": "nuxt", "version": ">= 3.0.0, < 4.0.0",
         "first_patched": None, "vulnerable": True},
    ])
    got = collect([adv])
    assert len(got) == 1
    assert got[0].backport_gap is True


class _Registry:
    def __init__(self, version):
        self.version = version

    def latest(self, ecosystem, package):
        return Release(ecosystem, package, version=self.version)


def _product(range_text=">= 3.0.0, < 4.0.0"):
    return UnfixedProduct("CVE-2026-9", "npm", "nuxt", range_text, "medium")


def test_a_latest_release_outside_the_range_withdraws_the_claim():
    assert confirm_with_registry([_product()], _Registry("4.6.2")) == []


def test_a_latest_release_inside_the_range_keeps_the_claim():
    kept = confirm_with_registry([_product()], _Registry("3.17.0"))
    assert len(kept) == 1
    assert kept[0].latest == "3.17.0"
    assert "still inside" in kept[0].latest_note


def test_an_unreachable_registry_keeps_the_claim_and_says_so():
    class Broken:
        def latest(self, ecosystem, package):
            return Release(ecosystem, package, error="network down")

    kept = confirm_with_registry([_product()], Broken())
    assert len(kept) == 1
    assert "network down" in kept[0].latest_note
