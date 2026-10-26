"""Find vulnerabilities by looking for a broken equation, not a familiar string.

A signature asks whether a response looks like something. An invariant asks whether
a relation that must hold actually holds, and reports the input where it fails. The
second is worth more, because the violation is the evidence: nobody has to be
persuaded that a string means what we say it means.

Every invariant here is three-state. True means the relation held on the samples
taken, False means it broke and names the sample, and None means the samples could
not settle it. Collapsing None into True is how a clean estate gets reported from
an unreachable host.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


@dataclass
class Sample:
    """One observation the invariant is evaluated against."""
    name: str
    value: object


@dataclass
class Verdict:
    invariant: str
    statement: str
    holds: bool | None
    detail: str = ""
    samples: int = 0

    @property
    def violated(self) -> bool:
        return self.holds is False

    @property
    def unsettled(self) -> bool:
        return self.holds is None


@dataclass
class Invariant:
    id: str
    statement: str
    why: str
    check: Callable[[list[Sample]], tuple[bool | None, str]]
    needs: int = 1


def evaluate(invariant: Invariant, samples: list[Sample]) -> Verdict:
    """Run one invariant, refusing to answer from too few samples."""
    if len(samples) < invariant.needs:
        return Verdict(
            invariant=invariant.id,
            statement=invariant.statement,
            holds=None,
            detail=f"needs {invariant.needs} samples, got {len(samples)}",
            samples=len(samples),
        )
    try:
        holds, detail = invariant.check(samples)
    except Exception as exc:
        return Verdict(
            invariant=invariant.id,
            statement=invariant.statement,
            holds=None,
            detail="check failed: " + type(exc).__name__,
            samples=len(samples),
        )
    return Verdict(
        invariant=invariant.id,
        statement=invariant.statement,
        holds=holds,
        detail=detail,
        samples=len(samples),
    )


# ---------------------------------------------------------------- the equations

def declared_length_equals_body(samples: list[Sample]):
    """A body that disagrees with its Content-Length was truncated or rewritten."""
    for sample in samples:
        declared, actual = sample.value
        if declared is None:
            continue
        if int(declared) != int(actual):
            return False, f"{sample.name}: declared {declared}, received {actual}"
    return True, "every body matched its declared length"


def page_size_is_respected(samples: list[Sample]):
    """A server that returns more than asked has not applied the limit."""
    for sample in samples:
        requested, returned = sample.value
        if int(returned) > int(requested):
            return False, f"{sample.name}: asked {requested}, got {returned}"
    return True, "no page exceeded its requested size"


def equal_inputs_give_equal_output(samples: list[Sample]):
    """Two spellings of one resource that differ prove the difference is unhandled."""
    if len(samples) < 2:
        return None, "needs two spellings"
    first, second = samples[0].value, samples[1].value
    if first == second:
        return True, "both spellings returned identical bytes"
    return False, f"{samples[0].name} and {samples[1].name} differ"


def every_listed_resource_resolves(samples: list[Sample]):
    """A list that names resources the same server will not serve is inconsistent."""
    missing = [s.name for s in samples if s.value != 200]
    if missing:
        return False, f"{len(missing)} listed resources did not resolve: {missing[:3]}"
    return True, f"all {len(samples)} listed resources resolved"


def repeated_read_is_stable(samples: list[Sample]):
    """A value that changes between two reads is not a version, it is a nonce."""
    if len(samples) < 2:
        return None, "needs two reads"
    values = {s.value for s in samples}
    if len(values) == 1:
        return True, "the value was identical across reads"
    return False, f"value changed between reads: {sorted(values)[:3]}"


def prefixed_path_is_required(samples: list[Sample]):
    """If the unprefixed path also answers, the prefix was never a control."""
    for sample in samples:
        with_prefix, without_prefix = sample.value
        if int(with_prefix) == 200 and int(without_prefix) == 200:
            return False, f"{sample.name}: both spellings answered 200"
    return True, "the prefix is enforced on every sample"


REGISTRY: list[Invariant] = [
    Invariant(
        id="content_length_equals_body",
        statement="the received body length equals the declared Content-Length",
        why="a mismatch means truncation, a rewriting proxy, or a lying header",
        check=declared_length_equals_body,
    ),
    Invariant(
        id="page_size_respected",
        statement="a page returns no more items than were requested",
        why="a server ignoring the limit is the first sign of an unbounded query",
        check=page_size_is_respected,
    ),
    Invariant(
        id="equal_inputs_equal_output",
        statement="two spellings of one resource return identical bytes",
        why="a difference proves the spelling reaches different code",
        check=equal_inputs_give_equal_output,
        needs=2,
    ),
    Invariant(
        id="listed_resources_resolve",
        statement="every resource a list names can be fetched",
        why="a listed name that does not resolve is a broken reference or a hidden one",
        check=every_listed_resource_resolves,
    ),
    Invariant(
        id="repeated_read_is_stable",
        statement="reading the same value twice returns the same value",
        why="a value that changes is a nonce, so any claim built on it is void",
        check=repeated_read_is_stable,
        needs=2,
    ),
    Invariant(
        id="prefix_is_required",
        statement="a prefixed path does not answer when the prefix is removed",
        why="if both answer, the prefix was a convention and not a control",
        check=prefixed_path_is_required,
    ),
]


def by_id(ident: str) -> Invariant:
    for invariant in REGISTRY:
        if invariant.id == ident:
            return invariant
    raise KeyError(ident)


def summarise(verdicts: list[Verdict]) -> dict:
    return {
        "evaluated": len(verdicts),
        "held": sum(1 for v in verdicts if v.holds is True),
        "violated": [v.invariant for v in verdicts if v.violated],
        "unsettled": [v.invariant for v in verdicts if v.unsettled],
    }
