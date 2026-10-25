"""OSV normalisation: the range fields are the point."""

from __future__ import annotations

from kataha.adapters.feeds.osv import ECOSYSTEMS, OsvFeed, normalize


def _item(**kw):
    base = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2026-1234"],
        "summary": "a problem",
        "affected": [{
            "package": {"ecosystem": "npm", "name": "left-pad"},
            "ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}],
        }],
        "references": [{"type": "FIX",
                        "url": "https://github.com/o/r/commit/abcdef1234567890"}],
    }
    base.update(kw)
    return base


def test_the_cve_alias_is_used_as_the_identifier():
    assert normalize(_item()).ident == "CVE-2026-1234"


def test_without_a_cve_the_osv_id_is_used():
    assert normalize(_item(aliases=[])).ident == "GHSA-aaaa-bbbb-cccc"


def test_the_fixed_event_becomes_first_patched():
    products = normalize(_item()).products
    assert products[0]["first_patched"] == "2.0.0"
    assert products[0]["product"] == "left-pad"


def test_the_introduced_event_becomes_the_range_start():
    assert ">= 1.0.0" in normalize(_item()).products[0]["version"]


def test_a_range_with_no_fixed_event_has_no_patched_version():
    item = _item(affected=[{
        "package": {"ecosystem": "npm", "name": "x"},
        "ranges": [{"events": [{"introduced": "1.0.0"}]}],
    }])
    assert normalize(item).products[0]["first_patched"] is None


def test_an_affected_entry_with_no_events_is_skipped():
    item = _item(affected=[{"package": {"ecosystem": "npm", "name": "x"}, "ranges": []}])
    assert normalize(item).products == []


def test_a_fix_reference_becomes_a_fix_commit():
    commits = normalize(_item()).fix_commits
    assert commits and commits[0].repo == "o/r"
    assert commits[0].sha == "abcdef1234567890"


def test_a_non_commit_reference_is_not_a_fix_commit():
    item = _item(references=[{"type": "WEB", "url": "https://example.com/advisory"}])
    assert normalize(item).fix_commits == []


# -- archive handling ------------------------------------------------------


def test_ecosystem_names_are_translated():
    feed = OsvFeed()
    assert feed.archive_url("pypi").endswith("/PyPI/all.zip")
    assert feed.archive_url("rubygems").endswith("/RubyGems/all.zip")
    assert feed.archive_url("composer").endswith("/Packagist/all.zip")


def test_the_archive_url_is_stable_for_an_unknown_ecosystem_name():
    assert OsvFeed().archive_url("Custom").endswith("/Custom/all.zip")


def test_entries_are_read_from_a_zip():
    import io
    import json
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("GHSA-1.json", json.dumps(_item()))
        zf.writestr("GHSA-2.json", json.dumps(_item(id="GHSA-2", aliases=[])))
    advisories = list(OsvFeed().iter_archive(buf.getvalue()))
    assert len(advisories) == 2


def test_the_limit_is_respected():
    import io
    import json
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(5):
            zf.writestr(f"x{i}.json", json.dumps(_item(id=f"GHSA-{i}", aliases=[])))
    assert len(list(OsvFeed().iter_archive(buf.getvalue(), limit=2))) == 2
