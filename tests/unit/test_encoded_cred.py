"""Base64 credential pairs.

The rule must decode before reporting. A base64 blob that decodes to prose is a
data URI or a hash; only <id>:<secret> is a credential.
"""

from __future__ import annotations

import base64

from kataha.services.webaudit import Observation, analyse, scan_encoded_credentials


def _obs(body):
    return Observation(url="https://docs.example.com", status=200, body=body)


def _pair(left="abcdefghij0123456789", right="ABCDEFGHIJ0123456789ab"):
    return base64.b64encode((left + ":" + right).encode()).decode()


def test_a_base64_id_secret_pair_is_flagged():
    body = '<script>const ELASTIC_KEY="' + _pair() + '";</script>'
    out = scan_encoded_credentials(_obs(body))
    assert len(out) == 1
    assert out[0].pattern == "exposed_credential_pair"
    assert out[0].severity_hint.value == "high"


def test_the_rule_names_the_variable_but_not_the_secret():
    body = 'ELASTIC_KEY="' + _pair() + '"'
    out = scan_encoded_credentials(_obs(body))
    assert "ELASTIC_KEY" in out[0].title
    assert out[0].evidence.count(":") <= 2
    assert "abcdefghij0123456789" not in out[0].evidence


def test_base64_of_prose_is_not_a_credential():
    blob = base64.b64encode(b"this is just a sentence, not a key").decode()
    assert scan_encoded_credentials(_obs('API_KEY="' + blob + '"')) == []


def test_a_hash_without_a_colon_is_ignored():
    blob = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
    assert scan_encoded_credentials(_obs('SOME_KEY="' + blob + '"')) == []


def test_a_plain_ascii_key_is_not_double_reported():
    """The plain-secret rule covers unencoded values; this rule stays out of it."""
    out = scan_encoded_credentials(_obs('API_KEY="AIza' + "a" * 35 + '"'))
    assert out == []


def test_analyse_includes_the_new_rule():
    body = 'ELASTIC_KEY="' + _pair() + '"'
    patterns = {c.pattern for c in analyse(_obs(body))}
    assert "exposed_credential_pair" in patterns
