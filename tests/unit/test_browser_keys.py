"""Browser API keys are public by design and must not be reported."""

from __future__ import annotations

from kataha.services.webaudit import Observation, scan_secrets

KEY = "AIzaSyDMnOJKJFJr0D8QgU9XJfMxOPtZPNKW_is"


def _obs(body):
    return Observation(url="https://site.example.com", status=200, body=body)


def test_a_maps_loader_key_is_not_reported():
    body = f'<script src="https://maps.googleapis.com/maps/api/js?key={KEY}"></script>'
    assert scan_secrets(_obs(body)) == []


def test_a_recaptcha_loader_key_is_not_reported():
    body = f'<script src="https://www.google.com/recaptcha/api.js?render={KEY}"></script>'
    assert scan_secrets(_obs(body)) == []


def test_a_key_outside_a_loader_is_still_reported():
    """A key in a config blob is a different thing from a loader URL."""
    out = scan_secrets(_obs('window.__CFG = {"googleKey": "' + KEY + '"}'))
    assert out and out[0].pattern == "exposed_secret"


def test_other_secret_types_are_unaffected():
    out = scan_secrets(_obs("AKIAABCDEFGHIJKLMNOP"))
    assert out and out[0].pattern == "exposed_secret"
