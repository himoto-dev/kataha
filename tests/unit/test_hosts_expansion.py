"""One scope row can name several hosts.

HackerOne lists "*.buddypress.org,bbpress.org,profiles.wordpress.org" as a single
asset. Reading that as one name produced a DNS failure, and the failure was recorded
as "this asset does not exist" -- true of the string, false of the three hosts.
"""

from __future__ import annotations

import pytest

from kataha.services.survey import host_of, hosts_of


def test_a_comma_list_expands_to_each_host():
    hosts = hosts_of("*.buddypress.org,bbpress.org,profiles.wordpress.org")
    assert hosts == ["buddypress.org", "bbpress.org", "profiles.wordpress.org"]


def test_a_trailing_star_is_not_part_of_the_name():
    assert hosts_of("www.fing.com*") == ["www.fing.com"]


def test_a_url_and_a_bare_host_in_one_row_both_survive():
    assert hosts_of("https://a.example.com/x, b.example.com") == [
        "a.example.com", "b.example.com",
    ]


def test_duplicates_collapse():
    assert hosts_of("a.example.com,a.example.com") == ["a.example.com"]


def test_the_expansion_is_bounded():
    sixty = ",".join("h" + str(i) + ".example.com" for i in range(60))
    assert len(hosts_of(sixty)) == 6


@pytest.mark.parametrize(
    "raw",
    ["* .example.com", "Firmware: Mali", "10.0.0.0/8", "notahost", ""],
)
def test_something_that_is_not_a_name_yields_nothing(raw):
    assert hosts_of(raw) == []
    assert host_of(raw) == ""


def test_host_of_returns_the_first_name_only():
    assert host_of("a.example.com,b.example.com") == "a.example.com"
