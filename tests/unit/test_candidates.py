"""Candidate generation: does a fingerprint justify looking further?"""

from __future__ import annotations

from kataha.core.models import AnalogTarget
from kataha.services.candidates import from_fingerprint
from kataha.services.hunt import Fingerprint


def _fp(url="https://app.example.com", techs=("nginx",)):
    return Fingerprint(url=url, status=200, technologies=list(techs))


def test_no_technology_means_no_candidate():
    """If nothing was identified, nothing justifies a round."""
    assert from_fingerprint(_fp(techs=())) == []


def test_affinity_produces_a_candidate_with_a_rationale():
    got = from_fingerprint(_fp(techs=("nginx",)))
    assert got
    for c in got:
        assert c.rationale, "a candidate without a rationale is not reviewable"
        assert c.target == "https://app.example.com"
        assert c.pattern in {"sibling_omission", "send_recv_asymmetry",
                             "boundary_missing", "spec_divergence", "state_desync"}


def test_unrelated_technology_produces_nothing():
    assert from_fingerprint(_fp(techs=("unknown-thing",))) == []


def test_wordpress_triggers_default_and_authz_patterns_only():
    got = from_fingerprint(_fp(techs=("wordpress",)))
    patterns = {c.pattern for c in got}
    assert "default_danger" in patterns
    assert "authz_gap" in patterns
    assert "state_desync" not in patterns


def test_analog_target_with_matching_repo_is_relevant():
    target = AnalogTarget(
        pattern="sibling_omission",
        repo="mosquitto/mosquitto",
        hypothesis="check the websocket path",
        score=2.0,
    )
    got = from_fingerprint(_fp(url="https://mosquitto.example.com", techs=("nginx",)), [target])
    assert any("mosquitto/mosquitto" in c.title for c in got)


def test_analog_target_without_affinity_is_dropped():
    """A broker bug says nothing about a PHP site."""
    target = AnalogTarget(
        pattern="sibling_omission",
        repo="mosquitto/mosquitto",
        hypothesis="websocket path",
    )
    got = from_fingerprint(_fp(techs=("wordpress",)), [target])
    assert not any("mosquitto/mosquitto" in c.title for c in got)


def test_candidates_are_deduplicated():
    got = from_fingerprint(_fp(techs=("nginx", "openresty")))
    keys = [(c.target, c.pattern, c.title) for c in got]
    assert len(keys) == len(set(keys))


def test_severity_hint_reflects_the_pattern():
    got = {c.pattern: c.severity_hint for c in from_fingerprint(_fp(techs=("java",)))}
    assert got.get("verify_consume_mismatch") is not None
    assert got["verify_consume_mismatch"].value == "high"