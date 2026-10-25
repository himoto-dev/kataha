"""Comparing consecutive releases: the four outcomes and what they mean."""

from __future__ import annotations

from pathlib import Path

from kataha.services import artifactdiff
from kataha.services.artifact import ArtifactCheck
from kataha.services.artifactdiff import compare, previous_version


def _fake(new_matched, old_matched, scanned=10):
    def _check(ecosystem, package, version, needles, workdir, paths=None):
        matched = new_matched if version == "2.0.0" else old_matched
        return ArtifactCheck(
            package=package, version=version, ecosystem=ecosystem,
            needles=list(needles), files_scanned=scanned,
            files_matching=len(matched), matched=list(matched),
        )
    return _check


def test_a_needle_only_in_the_newer_release_means_it_landed(monkeypatch):
    monkeypatch.setattr(artifactdiff, "check_package", _fake(["fixHelperName"], []))
    r = compare("npm", "pkg", "2.0.0", "1.9.0", ["fixHelperName"], Path("."))
    assert r.verdict == "landed"
    assert r.is_discrepancy is False


def test_a_needle_in_neither_release_means_it_is_missing(monkeypatch):
    monkeypatch.setattr(artifactdiff, "check_package", _fake([], []))
    r = compare("npm", "pkg", "2.0.0", "1.9.0", ["fixHelperName"], Path("."))
    assert r.verdict == "missing"
    assert r.is_discrepancy is True


def test_a_needle_in_both_releases_cannot_answer(monkeypatch):
    monkeypatch.setattr(artifactdiff, "check_package", _fake(["options"], ["options"]))
    r = compare("npm", "pkg", "2.0.0", "1.9.0", ["options"], Path("."))
    assert r.verdict == "generic"


def test_a_removed_line_that_is_gone_from_the_new_release_means_landed(monkeypatch):
    """A deletion-style fix: the old code is there before, gone after."""
    monkeypatch.setattr(artifactdiff, "check_package", _fake([], ["oldHelper"]))
    r = compare("npm", "pkg", "2.0.0", "1.9.0", [], Path("."), removed=["oldHelper"])
    assert r.verdict == "landed"
    assert r.removal_style is True


def test_a_removed_line_still_present_means_missing(monkeypatch):
    monkeypatch.setattr(artifactdiff, "check_package", _fake(["oldHelper"], ["oldHelper"]))
    r = compare("npm", "pkg", "2.0.0", "1.9.0", [], Path("."), removed=["oldHelper"])
    assert r.verdict == "generic"


def test_an_added_needle_that_never_arrives_is_missing(monkeypatch):
    monkeypatch.setattr(artifactdiff, "check_package", _fake([], []))
    r = compare("npm", "pkg", "2.0.0", "1.9.0", ["newHelper"], Path("."))
    assert r.verdict == "missing"


def test_an_error_is_unknown_not_missing(monkeypatch):
    def _boom(ecosystem, package, version, needles, workdir, paths=None):
        return ArtifactCheck(package=package, version=version, ecosystem=ecosystem,
                             needles=list(needles), error="registry down")
    monkeypatch.setattr(artifactdiff, "check_package", _boom)
    r = compare("npm", "pkg", "2.0.0", "1.9.0", ["x"], Path("."))
    assert r.verdict == "unknown"
    assert r.is_discrepancy is False


def test_previous_version_picks_the_neighbour():
    assert previous_version(["1.0.0", "1.9.0", "2.0.0"], "2.0.0") == "1.9.0"


def test_previous_version_handles_numeric_ordering():
    assert previous_version(["1.9.0", "1.10.0", "1.11.0"], "1.11.0") == "1.10.0"


def test_previous_version_of_the_first_release_is_none():
    assert previous_version(["1.0.0", "1.1.0"], "1.0.0") is None


def test_an_unknown_version_yields_none():
    assert previous_version(["1.0.0"], "9.9.9") is None
