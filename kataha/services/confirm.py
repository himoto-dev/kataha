"""A violation is a hypothesis until a second measurement agrees with it.

Two rounds in a row, an invariant broke and the break was mine: a request that
declared a type the server does not serve, and a comparison that called two
identical responses different because their lengths differed by one byte. In both
cases the equation was right and the measurement was wrong.

So a violation is not a finding. It is a claim that has to survive a second look,
and the second look has three outcomes: it reproduces, it does not, or it cannot be
settled. Only the first is allowed to leave this module as confirmed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from kataha.services.invariants import Invariant, Sample, Verdict, evaluate


@dataclass
class Confirmation:
    verdict: Verdict
    state: str = "unsettled"
    detail: str = ""
    attempts: int = 0

    @property
    def confirmed(self) -> bool:
        return self.state == "confirmed"

    @property
    def refuted(self) -> bool:
        return self.state == "refuted"


def confirm(
    invariant: Invariant,
    first_samples: list[Sample],
    retake: Callable[[], list[Sample]],
    attempts: int = 2,
) -> Confirmation:
    """Evaluate, and if it breaks, measure again before believing it."""
    verdict = evaluate(invariant, first_samples)
    if verdict.holds is not False:
        return Confirmation(verdict, "held" if verdict.holds else "unsettled",
                            verdict.detail, 1)

    seen = 0
    for _ in range(attempts):
        again = evaluate(invariant, retake())
        seen += 1
        if again.holds is False:
            return Confirmation(verdict, "confirmed",
                                "reproduced: " + again.detail, seen + 1)
        if again.holds is None:
            return Confirmation(verdict, "unsettled",
                                "retake could not settle: " + again.detail, seen + 1)

    return Confirmation(verdict, "refuted",
                        "did not reproduce in " + str(seen) + " retakes", seen + 1)


def summarise(items: list[Confirmation]) -> dict:
    states: dict[str, int] = {}
    for item in items:
        states[item.state] = states.get(item.state, 0) + 1
    return {
        "evaluated": len(items),
        "confirmed": [i.verdict.invariant for i in items if i.confirmed],
        "refuted": [i.verdict.invariant for i in items if i.refuted],
        "states": states,
    }
