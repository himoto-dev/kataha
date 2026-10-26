"""A rule that cannot fire is not a rule that passed."""

from kataha.services import webaudit

def obs(**over):
    base = dict(url="https://h/", status=200, headers={}, body="")
    base.update(over)
    return webaudit.Observation(**base)

def test_a_bare_response_applies_no_rule():
    # No CORS headers, no cookie, no body: nothing to judge.
    assert webaudit.applicable_rules(obs()) == []

def test_a_cookie_makes_the_cookie_rule_applicable():
    assert "cookies" in webaudit.applicable_rules(obs(headers={"set-cookie": "a=b"}))

def test_a_cors_header_makes_the_cors_rule_applicable():
    assert "cors" in webaudit.applicable_rules(
        obs(headers={"access-control-allow-origin": "*"}))

def test_a_long_body_makes_secret_scanning_applicable():
    assert "secrets" in webaudit.applicable_rules(obs(body="x" * 600))

def test_a_short_body_does_not():
    assert "secrets" not in webaudit.applicable_rules(obs(body="x" * 100))

def test_a_base64_run_makes_the_encoded_rule_applicable():
    assert "encoded" in webaudit.applicable_rules(obs(body="token=QWxhZGRpbjpvcGVuIHNlc2FtZQ=="))

def test_the_denominator_differs_between_two_hosts():
    # The point of the function: the same zero means different things.
    thin = webaudit.applicable_rules(obs())
    rich = webaudit.applicable_rules(
        obs(headers={"set-cookie": "s=1", "access-control-allow-origin": "*"},
            body="x" * 600))
    assert len(rich) > len(thin)
    assert len(thin) == 0
