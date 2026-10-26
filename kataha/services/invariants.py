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


def declared_type_matches_content(samples: list[Sample]):
    """A body that is not the type it declares was mislabelled by someone.

    A 200 saying image/png that returns HTML means a proxy rewrote it, a route fell
    through to an error page, or a stored object was replaced. Browsers act on the
    declared type, so the declaration is the security-relevant half.
    """
    for sample in samples:
        declared, body = sample.value
        text = (body or "").lstrip()[:200].lower()
        if not text:
            continue
        looks_html = text.startswith(("<!doctype", "<html", "<?xml", "<svg", "<head"))
        looks_json = text.startswith(("{", "["))
        kind = str(declared or "").split(";")[0].strip().lower()
        if not kind:
            continue
        # image/svg+xml is markup by definition, so it is the one image type a
        # <svg or <?xml body legitimately satisfies.
        if kind == "image/svg+xml":
            if not text.startswith(("<svg", "<?xml")):
                return False, f"{sample.name}: declared svg, body is not svg"
            continue
        if kind.startswith("image/") and (looks_html or looks_json):
            return False, f"{sample.name}: declared {kind}, body is markup"
        if kind == "application/json" and looks_html:
            return False, f"{sample.name}: declared json, body is markup"
        if kind.startswith("text/html") and looks_json:
            return False, f"{sample.name}: declared html, body is json"
    return True, "every body resembled its declared type"


def trailing_slash_equivalent(samples: list[Sample]):
    """One resource, two spellings. A difference means two code paths.

    The comparison is on status and on shape, not on byte length. Both spellings of
    /sales-portal-cms/.../asset returned the same JSON 404, and the only difference
    was that the body echoes the path it was asked for -- 236 bytes against 235. A
    length comparison called that a violation; the response was identical.
    """
    if len(samples) < 2:
        return None, "needs two spellings"
    first, second = samples[0].value, samples[1].value
    if first == second:
        return True, "both spellings returned the same status and shape"
    first_status, first_shape = first
    second_status, second_shape = second
    if first_status == second_status and first_shape == second_shape:
        return True, "same status and shape, differing only in echoed detail"
    return False, f"{samples[0].name} and {samples[1].name} differ: {first} vs {second}"


def case_equivalent(samples: list[Sample]):
    """Hostnames ignore case; path routing usually does not. Which applies here?"""
    if len(samples) < 2:
        return None, "needs two spellings"
    first, second = samples[0].value, samples[1].value
    if first == second:
        return True, "both cases returned the same status and length"
    return False, f"{samples[0].name} and {samples[1].name} differ"


def page_count_within_total(samples: list[Sample]):
    """A page cannot hold more items than the collection has."""
    for sample in samples:
        page, total = sample.value
        if int(page) > int(total):
            return False, f"{sample.name}: page holds {page}, collection has {total}"
    return True, "no page exceeded the collection size"

def pages_sum_to_total(samples: list[Sample]):
    """The parts must add up to the whole, or one of them is not what it claims.

    A declared total is required. The CMS asset listing declares none -- no header, no
    wrapper, just a bare array -- and comparing the unique count against the summed
    count is not this equation. That comparison reported a violation out of two
    numbers that were never meant to be equal.
    """
    compared = 0
    for sample in samples:
        page_sum, declared_total = sample.value
        if declared_total is None:
            continue
        compared += 1
        if int(page_sum) != int(declared_total):
            return False, f"{sample.name}: pages hold {page_sum}, total says {declared_total}"
    if compared == 0:
        return None, "no declared total to compare against"
    return True, f"the pages added up to the declared total in {compared} listings"


def no_duplicates_across_pages(samples: list[Sample]):
    """An item that appears on two pages means the paging cursor is not stable."""
    for sample in samples:
        names = sample.value
        if len(names) != len(set(names)):
            return False, f"{sample.name}: {len(names) - len(set(names))} repeats across pages"
    return True, "no item appeared twice across the pages"


def empty_page_ends_the_list(samples: list[Sample]):
    """A list that continues after an empty page is not being paged honestly."""
    seen_empty = False
    for sample in samples:
        count = sample.value
        if count == 0:
            seen_empty = True
        elif seen_empty:
            return False, f"{sample.name}: items after an empty page"
    return True, "the list ended at the first empty page"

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
    Invariant(
        id="declared_type_matches_content",
        statement="a body resembles the media type it declares",
        why="a mislabelled body is a rewrite, a fallthrough, or a replaced object",
        check=declared_type_matches_content,
    ),
    Invariant(
        id="trailing_slash_equivalent",
        statement="one resource spelled with and without a trailing slash is one resource",
        why="a difference means two code paths reachable by one name",
        check=trailing_slash_equivalent,
        needs=2,
    ),
    Invariant(
        id="case_equivalent",
        statement="one resource spelled in two cases returns the same thing",
        why="a difference means routing depends on case, which caching may not",
        check=case_equivalent,
        needs=2,
    ),
    Invariant(
        id="page_within_total",
        statement="no page holds more items than the collection contains",
        why="a page larger than the total means the total is not the total",
        check=page_count_within_total,
    ),
    Invariant(
        id="pages_sum_to_total",
        statement="the items across all pages add up to the declared total",
        why="a mismatch means the total is a guess or a page is silently truncated",
        check=pages_sum_to_total,
    ),
    Invariant(
        id="no_duplicates_across_pages",
        statement="no item appears on two pages of one listing",
        why="a repeat means the cursor is not stable and a client will miss items",
        check=no_duplicates_across_pages,
    ),
    Invariant(
        id="empty_page_ends_the_list",
        statement="an empty page ends the listing",
        why="items after an empty page mean the page numbering is not monotonic",
        check=empty_page_ends_the_list,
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
