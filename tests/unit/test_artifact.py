"""Artifact checks: what the published package actually contains."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from kataha.services.artifact import added_identifiers, search_archive


# -- identifier extraction -------------------------------------------------


def test_an_added_function_name_is_extracted():
    patch = (
        "--- a/index.js\n+++ b/index.js\n"
        "+function decodeRoutePath(input) {\n"
        "+  return input\n"
        "+}\n"
    )
    assert "decodeRoutePath" in added_identifiers(patch)


def test_a_name_present_on_a_removed_line_is_not_distinctive():
    """A rename keeps both spellings; neither separates patched from unpatched."""
    patch = (
        "--- a/index.js\n+++ b/index.js\n"
        "-const oldHelperName = 1\n"
        "+const oldHelperName = 2\n"
    )
    assert "oldHelperName" not in added_identifiers(patch)


def test_generic_words_are_not_needles():
    patch = "+const options = { function: true }\n"
    assert added_identifiers(patch) == []


def test_removed_lines_only_contribute_no_needles():
    assert added_identifiers("-const removedThing = 1\n") == []


def test_the_limit_is_respected():
    patch = "".join(f"+const name{i}abcde = {i}\n" for i in range(30))
    assert len(added_identifiers(patch, limit=5)) == 5


# -- archive search --------------------------------------------------------


def _tgz(tmp_path, files: dict[str, bytes]) -> Path:
    p = tmp_path / "pkg.tgz"
    with tarfile.open(p, "w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return p


def test_a_needle_inside_the_archive_is_found(tmp_path):
    p = _tgz(tmp_path, {"dist/index.js": b"function decodeRoutePath(x){return x}"})
    scanned, matching, seen, _hits = search_archive(p, ["decodeRoutePath"])
    assert (scanned, matching) == (1, 1)
    assert seen == ["decodeRoutePath"]


def test_an_archive_without_the_needle_reports_zero(tmp_path):
    p = _tgz(tmp_path, {"dist/index.js": b"function other(x){return x}"})
    scanned, matching, seen, _hits = search_archive(p, ["decodeRoutePath"])
    assert (scanned, matching) == (1, 0)
    assert seen == []


def test_several_files_are_all_scanned(tmp_path):
    p = _tgz(tmp_path, {
        "a.js": b"nothing here",
        "b.js": b"needleNameHere",
        "c.js": b"needleNameHere too",
    })
    scanned, matching, _, _hits = search_archive(p, ["needleNameHere"])
    assert scanned == 3
    assert matching == 2
