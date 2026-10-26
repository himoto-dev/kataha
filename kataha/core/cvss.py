"""CVSS 3.1 base score, computed rather than asserted.

Written because a severity written by hand is a guess with a decimal point on
it. Every vector in the advisories is parsed and scored here, so a typo in one
metric shows up as a different number instead of a confident sentence.

Reference: CVSS v3.1 Specification, section 7.1 (base metrics).
"""

from __future__ import annotations

from dataclasses import dataclass

# Metric weights, specification section 7.4.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

class VectorError(ValueError):
    """The vector cannot be scored. Never silently defaulted."""

def _roundup(value: float) -> float:
    """The specification's roundup: smallest 1-decimal number >= value."""
    i = int(round(value * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (i // 10000 + 1) / 10.0

@dataclass(frozen=True)
class Score:
    vector: str
    base: float
    impact: float
    exploitability: float

    @property
    def severity(self) -> str:
        """The rating band from the specification, section 5."""
        if self.base == 0.0:
            return "none"
        if self.base < 4.0:
            return "low"
        if self.base < 7.0:
            return "medium"
        if self.base < 9.0:
            return "high"
        return "critical"

def parse(vector: str) -> dict[str, str]:
    """Split a vector into metrics, refusing anything incomplete or unknown."""
    text = vector.strip()
    if text.upper().startswith("CVSS:3.1/"):
        text = text[len("CVSS:3.1/"):]
    parts: dict[str, str] = {}
    for chunk in text.split("/"):
        if not chunk:
            continue
        if ":" not in chunk:
            raise VectorError(f"metric without a value: {chunk!r}")
        key, value = chunk.split(":", 1)
        key = key.upper()
        if key not in _ORDER:
            raise VectorError(f"unknown metric: {key!r}")
        if key in parts:
            raise VectorError(f"metric given twice: {key!r}")
        parts[key] = value.upper()
    missing = [k for k in _ORDER if k not in parts]
    if missing:
        raise VectorError(f"missing metrics: {', '.join(missing)}")
    return parts

def score(vector: str) -> Score:
    """Score a complete CVSS 3.1 base vector."""
    m = parse(vector)
    for key, table in (("AV", _AV), ("AC", _AC), ("UI", _UI), ("C", _CIA),
                       ("I", _CIA), ("A", _CIA)):
        if m[key] not in table:
            raise VectorError(f"{key} has no such value: {m[key]!r}")
    if m["S"] not in ("U", "C"):
        raise VectorError(f"S has no such value: {m['S']!r}")
    if m["PR"] not in (_PR_UNCHANGED if m["S"] == "U" else _PR_CHANGED):
        raise VectorError(f"PR has no such value: {m['PR']!r}")

    changed = m["S"] == "C"
    iss = 1.0 - ((1.0 - _CIA[m["C"]]) * (1.0 - _CIA[m["I"]]) * (1.0 - _CIA[m["A"]]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss

    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]

    if impact <= 0:
        base = 0.0
    elif changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base = _roundup(min(impact + exploitability, 10.0))

    return Score(vector=vector.strip(), base=base, impact=impact,
                 exploitability=exploitability)

def build(*, av: str, ac: str, pr: str, ui: str, s: str, c: str, i: str, a: str) -> str:
    """Assemble a vector, so callers cannot mistype the order."""
    values = {"AV": av, "AC": ac, "PR": pr, "UI": ui, "S": s, "C": c, "I": i, "A": a}
    return "CVSS:3.1/" + "/".join(f"{k}:{values[k].upper()}" for k in _ORDER)
