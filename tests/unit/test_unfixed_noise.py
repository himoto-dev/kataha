"""An absent first_patched field is not a claim that no patch exists.

NVD lists affected CPEs as {"version": "*"} with no patched-version field at all.
Reading that absence as "no fix shipped" produced 105 claims that Cisco, Oracle, HP
and Check Point had never released a patch -- all of them wrong, and all of them
looked like exactly the kind of finding this project is looking for.
"""

from __future__ import annotations

from kataha.core.models import Advisory, Severity
from kataha.services.versions import unfixed_products


def _adv(products):
    return Advisory(ident="CVE-2026-9", summary="s", severity=Severity.HIGH, products=products)


def test_an_nvd_cpe_row_is_not_an_unfixed_claim():
    """No first_patched key at all means the source cannot answer."""
    got = unfixed_products(_adv([{
        "vendor": "cisco", "product": "call_manager", "version": "*", "vulnerable": True,
    }]))
    assert got == []


def test_a_ghsa_row_with_a_real_range_and_no_patch_is_a_claim():
    got = unfixed_products(_adv([{
        "vendor": "npm", "product": "nuxt", "version": ">= 3.0.0, < 4.0.0",
        "first_patched": None, "vulnerable": True,
    }]))
    assert len(got) == 1


def test_a_star_range_from_a_source_that_carries_the_field_is_still_vague():
    got = unfixed_products(_adv([{
        "vendor": "npm", "product": "x", "version": "*",
        "first_patched": None, "vulnerable": True,
    }]))
    assert got == []
