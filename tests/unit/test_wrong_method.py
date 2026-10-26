"""Method Not Allowed is the strongest possible evidence that a route exists.

my.account.posti.fi answered three API paths with

    405 {"detail":"Method 'GET' is not supported.","instance":"/api/accountrecovery/init"}

and the judge recorded them as absent, because 405 was not in its list of statuses
that mean something. A route that complains about the verb has been found.
"""

from __future__ import annotations

import pytest

from kataha.services.soft404 import judge

SHELL = "<!DOCTYPE html><html><body>app</body></html>"
PROBLEM = '{"detail":"Method \'GET\' is not supported.","instance":"/api/x"}'


@pytest.mark.parametrize("status", [405, 400, 422])
def test_a_route_that_complains_about_the_request_exists(status):
    verdict = judge("/api/x", status, PROBLEM, SHELL)
    assert verdict.exists is True
    assert "route exists" in verdict.reason


@pytest.mark.parametrize("status", [404, 410])
def test_a_missing_route_stays_missing(status):
    assert judge("/api/x", status, PROBLEM, SHELL).exists is False


def test_the_catch_all_still_outranks_a_successful_status():
    assert judge("/api/x", 200, SHELL, SHELL).exists is False


def test_a_405_that_is_actually_the_catch_all_is_still_the_catch_all():
    """Some proxies answer everything with 405; the body is what settles it."""
    assert judge("/api/x", 405, SHELL, SHELL).exists is False
