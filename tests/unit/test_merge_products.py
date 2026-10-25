"""Merging feeds instead of letting the last writer win.

NVD and GHSA describe the same CVE. Keyed on the identifier they collide, and
replacing wholesale meant an NVD ingest erased every first_patched value that a
GHSA ingest had contributed -- so the "is there a fix" question lost its data.
"""

from __future__ import annotations

from kataha.adapters.store.sqlite_cve import SqliteCveStore, _merge_products
from kataha.core.models import Advisory, Severity


def test_products_are_unioned_by_vendor_package_and_range():
    existing = [{"vendor": "npm", "product": "a", "version": ">= 1.0.0"}]
    incoming = [{"vendor": "npm", "product": "b", "version": ">= 2.0.0"}]
    merged = _merge_products(existing, incoming)
    assert len(merged) == 2


def test_the_entry_carrying_a_patched_version_wins():
    existing = [{"vendor": "npm", "product": "a", "version": ">= 1.0.0"}]
    incoming = [{"vendor": "npm", "product": "a", "version": ">= 1.0.0", "first_patched": "3.0.0"}]
    merged = _merge_products(existing, incoming)
    assert len(merged) == 1
    assert merged[0]["first_patched"] == "3.0.0"


def test_order_does_not_matter():
    richer = {"vendor": "npm", "product": "a", "version": "1", "first_patched": "3.0.0"}
    poorer = {"vendor": "npm", "product": "a", "version": "1"}
    assert _merge_products([richer], [poorer])[0]["first_patched"] == "3.0.0"
    assert _merge_products([poorer], [richer])[0]["first_patched"] == "3.0.0"


def test_upsert_preserves_the_ghsa_view_when_nvd_arrives_later(tmp_path):
    store = SqliteCveStore(tmp_path / "cve.db")
    try:
        ghsa = Advisory(
            ident="CVE-2026-1", source="ghsa", summary="ghsa view", severity=Severity.HIGH,
            products=[{"vendor": "npm", "product": "pkg", "version": ">= 1.0.0, < 2.0.0",
                       "first_patched": None, "vulnerable": True}],
        )
        nvd = Advisory(
            ident="CVE-2026-1", source="nvd", summary="nvd view", severity=Severity.HIGH,
            products=[{"vendor": "npm", "product": "pkg", "version": "*", "vulnerable": True}],
        )
        store.upsert(ghsa)
        store.upsert(nvd)
        adv = store.get("CVE-2026-1")
        assert adv is not None
        ranges = {p["version"] for p in adv.products}
        assert ">= 1.0.0, < 2.0.0" in ranges
        assert any("first_patched" in p for p in adv.products)
    finally:
        store.close()
