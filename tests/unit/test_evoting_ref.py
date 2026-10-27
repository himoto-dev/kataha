"""The specification's own vectors, against an implementation written from the text."""

import base64
import json
from pathlib import Path

import pytest

from kataha.services.evoting_ref import (recursive_hash, verify_decryption,
                                         verify_exponentiation, verify_plaintext_equality,
                                         verify_schnorr)

REPO = Path("_cp")
VECTORS = REPO / "src" / "test" / "resources"

pytestmark = pytest.mark.skipif(not VECTORS.exists(), reason="crypto-primitives clone not present")

def _b64i(s):
    return int.from_bytes(base64.b64decode(s), "big")

def _decode(v):
    if isinstance(v, list):
        return ("vector", [_decode(x) for x in v])
    t = v["type"]
    raw = v["value"]
    if t == "bytes":
        return ("bytes", base64.b64decode(raw))
    if t == "integer":
        return ("integer", _b64i(raw))
    if t == "string":
        return ("string", raw)
    raise ValueError(t)

def test_every_recursive_hash_vector_matches():
    cases = json.loads((VECTORS / "recursive-hash-sha3-256.json").read_text(encoding="utf-8"))
    assert len(cases) == 7
    for case in cases:
        got = recursive_hash([_decode(v) for v in case["input"]["values"]])
        assert got == base64.b64decode(case["output"]["hash"]), case["description"]

def test_the_schnorr_vector_verifies():
    case = json.loads((VECTORS / "zeroknowledgeproofs" / "verify-schnorr.json")
                      .read_text(encoding="utf-8"))[0]
    ctx, inp = case["context"], case["input"]
    ok = verify_schnorr(
        _b64i(ctx["p"]), _b64i(ctx["q"]), _b64i(ctx["g"]),
        _b64i(inp["statement"]), _b64i(inp["proof"]["e"]), _b64i(inp["proof"]["z"]),
        inp["additional_information"],
    )
    assert ok is True
    assert case["output"]["result"] == "true"

def test_a_tampered_proof_does_not_verify():
    case = json.loads((VECTORS / "zeroknowledgeproofs" / "verify-schnorr.json")
                      .read_text(encoding="utf-8"))[0]
    ctx, inp = case["context"], case["input"]
    e = _b64i(inp["proof"]["e"])
    ok = verify_schnorr(
        _b64i(ctx["p"]), _b64i(ctx["q"]), _b64i(ctx["g"]),
        _b64i(inp["statement"]), (e + 1) % _b64i(ctx["q"]), _b64i(inp["proof"]["z"]),
        inp["additional_information"],
    )
    assert ok is False


def test_every_exponentiation_vector_matches():
    cases = json.loads((VECTORS / "zeroknowledgeproofs" / "verify-exponentiation.json")
                       .read_text(encoding="utf-8"))
    assert len(cases) == 3
    for case in cases:
        ctx, inp = case["context"], case["input"]
        ok = verify_exponentiation(
            _b64i(ctx["p"]), _b64i(ctx["q"]),
            [_b64i(x) for x in inp["bases"]],
            [_b64i(x) for x in inp["statement"]],
            _b64i(inp["proof"]["e"]), _b64i(inp["proof"]["z"]),
            inp["additional_information"],
        )
        assert ok is (case["output"]["verif_result"] == "true"), case["description"]


def test_every_plaintext_equality_vector_matches():
    cases = json.loads((VECTORS / "zeroknowledgeproofs" / "verify-plaintext-equality.json")
                       .read_text(encoding="utf-8"))
    assert len(cases) == 2
    for case in cases:
        ctx, inp = case["context"], case["input"]
        c, d = inp["upper_c"], inp["upper_c_prime"]
        ok = verify_plaintext_equality(
            _b64i(ctx["p"]), _b64i(ctx["q"]), _b64i(ctx["g"]),
            _b64i(inp["h"]), _b64i(inp["h_prime"]),
            _b64i(c["gamma"]), _b64i(c["phis"][0]),
            _b64i(d["gamma"]), _b64i(d["phis"][0]),
            _b64i(inp["proof"]["e"]),
            _b64i(inp["proof"]["z"][0]), _b64i(inp["proof"]["z"][1]),
            inp["i_aux"],
        )
        assert ok is (case["output"]["output"] == "true"), case["description"]


def test_every_decryption_vector_matches():
    cases = json.loads((VECTORS / "zeroknowledgeproofs" / "verify-decryption.json")
                       .read_text(encoding="utf-8"))
    assert len(cases) == 3
    for case in cases:
        ctx, inp = case["context"], case["input"]
        c = inp["ciphertext"]
        ok = verify_decryption(
            _b64i(ctx["p"]), _b64i(ctx["q"]), _b64i(ctx["g"]),
            _b64i(c["gamma"]),
            [_b64i(x) for x in inp["public_key"]],
            [_b64i(x) for x in c["phis"]],
            [_b64i(x) for x in inp["message"]],
            _b64i(inp["proof"]["e"]),
            [_b64i(x) for x in inp["proof"]["z"]],
            inp["additional_information"],
        )
        assert ok is (case["output"]["verif_result"] == "true"), case["description"]
