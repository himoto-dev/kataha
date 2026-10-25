"""Hunt service tests: planning, admission, and refusal accounting.

No network. Two things are under test and they are different:

* `plan` sorts a programme's *declared* assets. Those are in scope by
  definition, so the interesting assertion is about eligibility, not scope.
* `admit` gates a *discovered* target. This is where a scanner can actually
  leave scope, so the tests here are adversarial.
"""

from __future__ import annotations

from kataha.ports.platform import Asset
from kataha.services import hunt


def _asset(identifier, kind="url", bounty=True, eligible=True, handle="demo"):
    return Asset(
        platform="hackerone",
        handle=handle,
        identifier=identifier,
        asset_type=kind,
        bounty_eligible=bounty,
        submission_eligible=eligible,
    )


# -- plan: sorts declared assets ------------------------------------------


def test_plan_keeps_declared_assets_because_they_define_the_scope():
    assets = [_asset("app.example.com"), _asset("other.com")]
    p = hunt.plan("demo", assets)
    assert [a.identifier for a in p.allowed] == ["app.example.com", "other.com"]
    assert p.refused == []


def test_plan_drops_assets_not_open_for_submission():
    assets = [_asset("app.example.com"), _asset("staging.example.com", eligible=False)]
    p = hunt.plan("demo", assets)
    assert [a.identifier for a in p.allowed] == ["app.example.com"]
    assert any("not eligible for submission" in d.reason for d in p.refused)


def test_empty_programme_plans_nothing_and_says_so():
    p = hunt.plan("empty", [])
    assert p.allowed == []
    assert p.scope.is_empty is True


# -- admit: gates discovered targets --------------------------------------


def test_admit_allows_a_declared_host():
    p = hunt.plan("demo", [_asset("app.example.com")])
    assert hunt.admit(p, "app.example.com").allowed


def test_admit_refuses_an_unlisted_host_and_records_it():
    p = hunt.plan("demo", [_asset("app.example.com")])
    before = len(p.refused)
    d = hunt.admit(p, "evil.net")
    assert d.allowed is False
    assert d.reason == "not listed in scope"
    assert len(p.refused) == before + 1


def test_admit_refuses_when_scope_is_empty():
    """A programme we failed to parse must not become a licence."""
    p = hunt.plan("unparsed", [])
    d = hunt.admit(p, "anything.example")
    assert d.allowed is False
    assert "fail closed" in d.reason


def test_admit_honours_exclusions():
    p = hunt.plan(
        "demo",
        [_asset("app.example.com"), _asset("internal.example.com")],
        exclusions=["internal.example.com"],
    )
    assert hunt.admit(p, "app.example.com").allowed
    assert not hunt.admit(p, "internal.example.com").allowed


def test_admit_refuses_a_lookalike_suffix():
    p = hunt.plan("demo", [_asset("*.example.com", kind="wildcard")])
    assert hunt.admit(p, "a.example.com").allowed
    assert not hunt.admit(p, "example.com").allowed
    assert not hunt.admit(p, "notexample.com").allowed
    assert not hunt.admit(p, "example.com.evil.net").allowed


def test_admit_refuses_a_redirect_style_host():
    p = hunt.plan("demo", [_asset("app.example.com")])
    assert not hunt.admit(p, "app.example.com.evil.net").allowed


# -- helpers --------------------------------------------------------------


def test_title_extraction():
    assert hunt._title("<html><title>Hello</title></html>") == "Hello"
    assert hunt._title("<TITLE>Upper</TITLE>") == "Upper"
    assert hunt._title("no title here") == ""


def test_technology_inference_from_headers_and_body():
    class H(dict):
        def get(self, k, d=None):
            return dict.get(self, k.lower(), d)

    headers = H({"server": "nginx/1.25", "x-powered-by": "PHP/8.2"})
    techs = hunt._technologies(headers, "<link href=wp-content/x.css>")
    assert "nginx" in techs
    assert "php" in techs
    assert "wordpress" in techs


def test_as_url_adds_scheme_once():
    assert hunt._as_url("example.com") == "https://example.com"
    assert hunt._as_url("http://example.com/x") == "http://example.com/x"