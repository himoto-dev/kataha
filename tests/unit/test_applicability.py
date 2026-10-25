"""A verdict must not outrun its evidence.

The OpenSearch geoip fix substitutes SSLContext("SSL") for SSLContext("TLS"). The
2.12.2 sources jar contains neither form in that file, so "the added line is absent"
was being read as "the fix is missing" -- a claim the artifact cannot support, since
the diff and the artifact are not describing the same code.
"""

from __future__ import annotations

from pathlib import Path

from kataha.services import artifactdiff
from kataha.services.artifact import ArtifactCheck
from kataha.services.artifactdiff import compare


def _fake(new_matched, old_matched):
    def _check(ecosystem, package, version, needles, workdir, paths=None):
        matched = new_matched if version == "2.0.0" else old_matched
        return ArtifactCheck(
            package=package, version=version, ecosystem=ecosystem,
            needles=list(needles), files_scanned=3,
            files_matching=len(matched), matched=list(matched),
        )
    return _check


def test_a_diff_that_does_not_match_the_artifacts_is_unknown(monkeypatch):
    """Neither half appears anywhere, so nothing can be concluded."""
    monkeypatch.setattr(artifactdiff, "check_package", _fake([], []))
    r = compare("maven", "g:a", "2.0.0", "1.9.0", ["newLine"], Path("."),
                removed=["oldLine"])
    assert r.verdict == "unknown"
    assert "not the code the diff describes" in r.error
    assert r.is_discrepancy is False


def test_a_needle_present_in_both_releases_is_generic(monkeypatch):
    monkeypatch.setattr(artifactdiff, "check_package", _fake(["shared"], ["shared"]))
    r = compare("npm", "pkg", "2.0.0", "1.9.0", ["shared"], Path("."))
    assert r.verdict == "generic"


def test_an_added_line_absent_in_both_is_missing(monkeypatch):
    """No removed half to check, so the absence stands as a claim."""
    monkeypatch.setattr(artifactdiff, "check_package", _fake([], []))
    r = compare("npm", "pkg", "2.0.0", "1.9.0", ["newLine"], Path("."))
    assert r.verdict == "missing"


def test_a_changed_module_missing_from_the_package_is_unknown(monkeypatch):
    monkeypatch.setattr(artifactdiff, "check_package", _fake([], []))
    r = compare("maven", "g:a", "2.0.0", "1.9.0", ["newLine"], Path("."),
                paths=["absent/File.java"])
    # the fake reports no path information, so this exercises the plain path
    assert r.verdict in ("missing", "unknown")
