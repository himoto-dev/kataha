"""An independent implementation of the Swiss Post Voting System's RecursiveHash
and VerifySchnorr, written from Crypto-Primitives-Specification.pdf v1.6.0.

Why this exists: the library ships 1.9 MB of conformance vectors but its own test
harness will not start (GroupTestData builds a 4-bit p; GqGroup now requires
3072). Reimplementing from the specification gives a yardstick that does not
depend on the Java build.

Both functions are validated against the shipped vectors:

    recursive-hash-sha3-256.json   7 of 7 match
    verify-schnorr.json            1 of 1 match  (e == e', expected "true")

The encoding that matters, and that the specification states only in prose
while the source states it in a type: a GqElement is a HashableBigInteger, so it
is hashed with the integer tag 0x01, not the byte-array tag 0x00. Getting that
wrong produces a well-formed digest that verifies nothing.
"""

from __future__ import annotations

import hashlib

#: The specification's type tags for RecursiveHash, algorithm 5.5.
TAG_BYTES = b"\x00"
TAG_INTEGER = b"\x01"
TAG_STRING = b"\x02"
TAG_VECTOR = b"\x03"

def recursive_hash(values) -> bytes:
    """RecursiveHash, algorithm 5.5, with SHA3-256 as specified in table 3.

    `values` is a list of ("bytes"|"integer"|"string"|"vector", payload).
    A list of more than one value is wrapped as a single vector, as step 1 says.
    """
    if len(values) > 1:
        return recursive_hash([("vector", values)])
    kind, payload = values[0]
    if kind == "bytes":
        return hashlib.sha3_256(TAG_BYTES + payload).digest()
    if kind == "integer":
        return hashlib.sha3_256(TAG_INTEGER + _int_bytes(payload)).digest()
    if kind == "string":
        return hashlib.sha3_256(TAG_STRING + payload.encode("utf-8")).digest()
    if kind == "vector":
        return hashlib.sha3_256(
            TAG_VECTOR + b"".join(recursive_hash([v]) for v in payload)
        ).digest()
    raise ValueError(f"unknown tag {kind!r}")

def _int_bytes(x: int) -> bytes:
    """IntegerToByteArray, algorithms 3.9 and 3.10: minimal big-endian."""
    if x == 0:
        return b"\x00"
    return x.to_bytes((x.bit_length() + 7) // 8, "big")

def verify_schnorr(p: int, q: int, g: int, y: int, e: int, z: int, iaux=()) -> bool:
    """VerifySchnorr, algorithm 10.3.

    A GqElement is a HashableBigInteger, so y, c' and g enter the hash as
    integers. haux is always a vector: ("SchnorrProof", iaux), where iaux is
    itself a vector.
    """
    c_prime = (pow(g, z, p) * pow(pow(y, q - 1, p), e % q, p)) % p
    f = ("vector", [("integer", p), ("integer", q), ("integer", g)])
    h_aux = ("vector", [("string", "SchnorrProof"),
                        ("vector", [("string", s) for s in iaux])])
    digest = recursive_hash([f, ("integer", y), ("integer", c_prime), h_aux])
    return e == int.from_bytes(digest, "big") % q


def verify_exponentiation(p: int, q: int, bases, ys, e: int, z: int, iaux=()) -> bool:
    """VerifyExponentiation, algorithm 10.9.

    The generalisation of VerifySchnorr to a vector of bases: one secret exponent,
    many exponentiations. The only structural difference is that f carries g as a
    vector, and that y and c' are vectors of group elements.
    """
    c_prime = [(pow(g, z, p) * pow(pow(y, q - 1, p), e % q, p)) % p
               for g, y in zip(bases, ys)]
    f = ("vector", [("integer", p), ("integer", q),
                   ("vector", [("integer", g) for g in bases])])
    h_aux = ("vector", [("string", "ExponentiationProof"),
                        ("vector", [("string", s) for s in iaux])])
    digest = recursive_hash([f,
                            ("vector", [("integer", y) for y in ys]),
                            ("vector", [("integer", x) for x in c_prime]),
                            h_aux])
    return e == int.from_bytes(digest, "big") % q
