"""Unauthenticated web rules, each paired with the decoy that must stay quiet."""

from __future__ import annotations

from kataha.services.webaudit import (
    PROBE_ORIGIN,
    Observation,
    analyse,
    check_cookies,
    check_cors,
    scan_secrets,
)


def _obs(**kw):
    kw.setdefault("url", "https://app.example.com")
    return Observation(**kw)


# -- CORS ----------------------------------------------------------------


def test_reflected_origin_with_credentials_is_flagged():
    obs = _obs(headers={
        "access-control-allow-origin": PROBE_ORIGIN,
        "access-control-allow-credentials": "true",
    })
    out = check_cors(obs)
    assert len(out) == 1
    assert out[0].pattern == "cors_credentials_reflection"
    assert out[0].severity_hint.value == "high"


def test_reflection_without_credentials_is_not_a_finding():
    obs = _obs(headers={"access-control-allow-origin": PROBE_ORIGIN})
    assert check_cors(obs) == []


def test_wildcard_is_not_a_finding_even_with_credentials():
    """A wildcard cannot carry credentials, so the browser drops the cookie."""
    obs = _obs(headers={
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
    })
    assert check_cors(obs) == []


def test_a_fixed_origin_is_respected():
    obs = _obs(headers={
        "access-control-allow-origin": "https://app.example.com",
        "access-control-allow-credentials": "true",
    })
    assert check_cors(obs) == []


def test_no_cors_headers_is_quiet():
    assert check_cors(_obs()) == []


# -- secrets -------------------------------------------------------------


def test_aws_key_is_flagged_and_redacted():
    obs = _obs(body="var k = 'AKIAABCDEFGHIJKLMNOP';")
    out = scan_secrets(obs)
    assert out and out[0].pattern == "exposed_secret"
    assert "AKIAABCDEFGHIJKLMNOP" not in out[0].evidence
    assert "*" in out[0].evidence


def test_private_key_is_critical():
    obs = _obs(body="-----BEGIN RSA PRIVATE KEY-----\nabc\n")
    out = scan_secrets(obs)
    assert out[0].severity_hint.value == "critical"


def test_stripe_and_slack_shapes_are_flagged():
    obs = _obs(body="sk_live_" + "51Hkq8Zr2WmNvB4tYpLc9XdE" + " xoxb-1234567890-abcdef")
    kinds = {c.title.split()[0] for c in scan_secrets(obs)}
    assert "stripe_secret" in kinds
    assert "slack_token" in kinds


def test_ordinary_javascript_is_quiet():
    obs = _obs(body="function a(b){return b+1} var x = 'hello world';")
    assert scan_secrets(obs) == []


def test_short_high_entropy_noise_is_not_flagged():
    obs = _obs(body="var id = 'a8Fk2Lm9Qp';")
    assert scan_secrets(obs) == []


# -- cookies -------------------------------------------------------------


def test_session_cookie_without_secure_is_flagged():
    obs = _obs(headers={"set-cookie": "session=abc123; Path=/"})
    out = check_cookies(obs)
    assert out and out[0].pattern == "weak_cookie"
    assert "Secure" in out[0].title


def test_hardened_session_cookie_is_quiet():
    obs = _obs(headers={
        "set-cookie": "session=abc; Secure; HttpOnly; SameSite=Lax"
    })
    assert check_cookies(obs) == []


def test_tracking_cookie_is_not_a_session_cookie():
    obs = _obs(headers={"set-cookie": "theme=dark; Path=/"})
    assert check_cookies(obs) == []


# -- aggregate -----------------------------------------------------------


def test_analyse_runs_every_rule():
    obs = _obs(
        headers={
            "access-control-allow-origin": PROBE_ORIGIN,
            "access-control-allow-credentials": "true",
            "set-cookie": "session=x; Path=/",
        },
        body="AKIAABCDEFGHIJKLMNOP",
    )
    patterns = {c.pattern for c in analyse(obs)}
    assert patterns == {"cors_credentials_reflection", "exposed_secret", "weak_cookie"}