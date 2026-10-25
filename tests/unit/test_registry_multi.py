"""Registry parsing for the ecosystems OSV covers."""

from __future__ import annotations

from kataha.adapters.registry.json_registry import (
    JsonRegistry,
    parse_go_list,
    parse_maven,
    parse_nuget,
    parse_rubygems,
)


# -- pure parsers ----------------------------------------------------------


def test_go_returns_the_last_listed_version():
    assert parse_go_list("v1.0.0\nv1.2.0\nv1.1.0") == "v1.1.0"


def test_go_empty_list_is_empty_string():
    assert parse_go_list("") == ""


def test_rubygems_takes_the_first_release():
    assert parse_rubygems([{"number": "3.2.1"}, {"number": "3.2.0"}]) == "3.2.1"


def test_rubygems_empty_list_is_empty_string():
    assert parse_rubygems([]) == ""


def test_rubygems_non_list_is_empty_string():
    assert parse_rubygems({"error": "not found"}) == ""


def test_nuget_takes_the_last_version():
    assert parse_nuget({"versions": ["1.0.0", "2.0.0"]}) == "2.0.0"


def test_nuget_without_versions_is_empty():
    assert parse_nuget({}) == ""


def test_maven_prefers_the_latest_element():
    xml = "<metadata><versioning><latest>9.9.9</latest><versions><version>1.0</version></versions></versioning></metadata>"
    assert parse_maven(xml) == "9.9.9"


def test_maven_falls_back_to_the_last_version_element():
    xml = "<metadata><versions><version>1.0</version><version>1.1</version></versions></metadata>"
    assert parse_maven(xml) == "1.1"


def test_maven_with_nothing_is_empty():
    assert parse_maven("") == ""


# -- url shapes ------------------------------------------------------------


def test_go_url_uses_the_proxy_layout():
    url = JsonRegistry()._go_url("github.com/hashicorp/vault")
    assert url == "https://proxy.golang.org/github.com/hashicorp/vault/@v/list"


def test_maven_url_splits_the_coordinates():
    url = JsonRegistry()._maven_url("org.apache.inlong:inlong")
    assert url.endswith("/org/apache/inlong/inlong/maven-metadata.xml")


def test_nuget_url_lowercases_the_id():
    assert JsonRegistry()._nuget_url("Microsoft.AspNetCore.App") .endswith(
        "/microsoft.aspnetcore.app/index.json"
    )


def test_maven_without_an_artifact_is_an_error():
    import pytest

    from kataha.core.errors import AdapterError

    with pytest.raises(AdapterError):
        JsonRegistry()._maven_url("org.apache.inlong")


def test_an_unknown_ecosystem_reports_unsupported():
    release = JsonRegistry().latest("cargo", "serde")
    assert release.known is False
    assert "unsupported" in release.error
