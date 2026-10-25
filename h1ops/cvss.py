"""CVSS v3.1 base score, so severity is computed rather than guessed."""

from __future__ import annotations

import math
from dataclasses import dataclass

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

SEVERITY_BANDS = (
    (0.0, 0.0, "none"),
    (0.1, 3.9, "low"),
    (4.0, 6.9, "medium"),
    (7.0, 8.9, "high"),
    (9.0, 10.0, "critical"),
)


class CvssError(ValueError):
    pass


def _roundup(value: float) -> float:
    scaled = int(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


@dataclass
class Vector:
    av: str = "N"
    ac: str = "L"
    pr: str = "N"
    ui: str = "N"
    s: str = "U"
    c: str = "N"
    i: str = "N"
    a: str = "N"

    @classmethod
    def parse(cls, text: str) -> "Vector":
        body = text.strip()
        prefix = "CVSS:3.1/"
        if body.upper().startswith(prefix.upper()):
            body = body[len(prefix):]
        parts: dict[str, str] = {}
        for chunk in body.split("/"):
            if not chunk:
                continue
            if ":" not in chunk:
                raise CvssError(f"malformed metric {chunk!r}")
            key, _, val = chunk.partition(":")
            parts[key.strip().upper()] = val.strip().upper()
        needed = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
        missing = needed - set(parts)
        if missing:
            raise CvssError(f"missing metrics: {sorted(missing)}")
        return cls(
            av=parts["AV"], ac=parts["AC"], pr=parts["PR"], ui=parts["UI"],
            s=parts["S"], c=parts["C"], i=parts["I"], a=parts["A"],
        )

    def validate(self) -> None:
        checks = (("AV", self.av, AV), ("AC", self.ac, AC), ("UI", self.ui, UI),
                  ("C", self.c, CIA), ("I", self.i, CIA), ("A", self.a, CIA))
        for name, value, table in checks:
            if value not in table:
                raise CvssError(f"{name}={value!r} is not a valid metric value")
        if self.s not in {"U", "C"}:
            raise CvssError("S must be U or C")
        if self.pr not in PR_UNCHANGED:
            raise CvssError("PR must be N, L or H")

    def base_score(self) -> float:
        self.validate()
        changed = self.s == "C"
        iss = 1.0 - ((1.0 - CIA[self.c]) * (1.0 - CIA[self.i]) * (1.0 - CIA[self.a]))
        if changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        else:
            impact = 6.42 * iss
        pr_table = PR_CHANGED if changed else PR_UNCHANGED
        exploitability = 8.22 * AV[self.av] * AC[self.ac] * pr_table[self.pr] * UI[self.ui]
        if impact > 0:
            if changed:
                return _roundup(min(1.08 * (impact + exploitability), 10.0))
            return _roundup(min(impact + exploitability, 10.0))
        return 0.0

    def severity(self) -> str:
        score = self.base_score()
        for low, high, label in SEVERITY_BANDS:
            if low <= score <= high:
                return label
        return "critical"
