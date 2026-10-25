"""Fix-commit extraction must not invent commits out of unrelated URLs.

NVD references are mostly prose links. A pattern generous enough to catch
git.openssl.org also caught "?id=40333169" on a news page and "?id=1047991" on a
vendor page, because decimal ids are valid hexadecimal. Those became fix commits,
and a fix commit is what the range measurement trusts.
"""

from __future__ import annotations

from kataha.adapters.feeds.nvd import _fix_commits


def _cve(*urls, tags=("Patch",)):
    return {"references": [{"url": u, "tags": list(tags)} for u in urls]}


def test_github_commit_urls_are_extracted():
    out = _fix_commits(_cve("https://github.com/o/r/commit/1914b3ee2a18102d0a94cbdbbfeae1afa03edd17"))
    assert len(out) == 1
    assert out[0].repo == "o/r"
    assert out[0].sha.startswith("1914b3ee")


def test_gitlab_commit_urls_are_extracted():
    out = _fix_commits(_cve("https://gitlab.com/g/sub/proj/-/commit/abcdef1234567890"))
    assert len(out) == 1
    assert out[0].sha == "abcdef1234567890"


def test_a_decimal_row_id_is_not_a_commit():
    """The regression: a news item id parsed as a sha."""
    assert _fix_commits(_cve("https://news.ycombinator.com/item?id=40333169")) == []


def test_a_short_decimal_detail_id_is_not_a_commit():
    assert _fix_commits(_cve("http://www.sybase.com/detail?id=1047991")) == []


def test_an_all_digit_sha_of_commit_length_is_rejected():
    """Still decimal, even at length: no letter means it is a row id."""
    assert _fix_commits(_cve("https://example.com/x/commit/123456789012")) == []


def test_a_gitweb_style_commit_is_accepted():
    out = _fix_commits(_cve("https://git.openssl.org/gitweb/?p=openssl.git;a=commit;h=abcdef1234567890"))
    assert len(out) == 1
    assert out[0].sha == "abcdef1234567890"


def test_duplicates_collapse():
    url = "https://github.com/o/r/commit/1914b3ee2a18102d0a94cbdbbfeae1afa03edd17"
    assert len(_fix_commits(_cve(url, url))) == 1
