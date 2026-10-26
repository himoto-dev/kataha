"""The payload that leaves this process must be the payload that arrives.

Discord renders mojibake when the bytes and the declared charset disagree, so the
body is encoded once, explicitly, and the header states what those bytes are.
Japanese is never escaped to a \\u sequence: escaping survives the wire but makes a
failed request unreadable at exactly the moment it needs reading.

The literals in this file are written as escapes for the same reason. A test that
asserts encoding correctness must not itself depend on the encoding being correct.
"""

from __future__ import annotations

import json

import pytest

from kataha.adapters.notify.discord import Embed, load_url, send

# U+30E9 U+30A6 U+30F3 U+30C9 = ra-u-n-do
ROUND = "\u30e9\u30a6\u30f3\u30c9 50/200"
# U+672A U+8A8D U+8A3C = unauthenticated
UNAUTH = "\u672a\u8a8d\u8a3c"


def _body(embed):
    return json.dumps(embed.payload(), ensure_ascii=False).encode("utf-8")


def test_japanese_survives_the_encoding():
    embed = Embed(title=ROUND, description=UNAUTH)
    restored = json.loads(_body(embed).decode("utf-8"))
    assert restored['embeds'][0]['title'] == ROUND
    assert restored['embeds'][0]['description'] == UNAUTH


def test_the_body_carries_no_escape_sequence():
    body = _body(Embed(title=ROUND))
    assert b'\\u' not in body
    body.decode("utf-8")


def test_the_round_trip_reproduces_the_codepoints():
    restored = json.loads(_body(Embed(title=ROUND)).decode("utf-8"))
    assert [hex(ord(c)) for c in restored['embeds'][0]['title'][:4]] == [
        "0x30e9", "0x30a6", "0x30f3", "0x30c9"
    ]


def test_an_embed_without_fields_omits_the_key():
    payload = Embed(title="t").payload()
    assert 'fields' not in payload['embeds'][0]


def test_fields_are_carried_in_order():
    embed = Embed(title="t", fields=[("a", "1", True), ("b", "2", False)])
    fields = embed.payload()['embeds'][0]['fields']
    assert [f['name'] for f in fields] == ['a', 'b']
    assert [f['inline'] for f in fields] == [True, False]


def test_an_overlong_field_is_truncated_rather_than_rejected():
    embed = Embed(title="t", fields=[("n", "x" * 2000, True)])
    value = embed.payload()['embeds'][0]['fields'][0]['value']
    assert len(value) == 1024


def test_an_empty_field_value_becomes_a_placeholder():
    embed = Embed(title="t", fields=[("n", "", True)])
    assert embed.payload()['embeds'][0]['fields'][0]['value'] == '-'


def test_a_non_discord_url_is_refused_before_any_request():
    with pytest.raises(ValueError):
        send("https://example.com/hook", Embed(title="t"))


def test_a_missing_webhook_file_is_refused(tmp_path):
    target = tmp_path / "none.json"
    target.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        load_url(str(target))
