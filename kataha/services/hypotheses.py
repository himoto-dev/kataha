"""Turn a classified advisory into a question about a host.

The corpus knows what shape a defect takes. A host shows what it can do. The gap
between them is a probe: a request whose answer settles whether the shape is
present. This module writes the probe, not the exploit -- every question here is a
GET the site would answer to any visitor, and none of them sends a payload.

A hypothesis is only worth carrying if it names what would refute it. Each one
below states the answer that would make it false, so a null result is information
rather than a shrug.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Hypothesis:
    pattern: str
    statement: str
    probe: str          # a relative path or a description of the request
    refuted_by: str     # the answer that would make this false
    weight: float = 1.0


# Each entry is keyed by the taxonomy pattern it comes from, so the corpus and the
# probe set stay in step: a pattern with no hypothesis is a pattern that cannot be
# used against a host, and that gap is worth seeing.
HYPOTHESES: dict[str, tuple[Hypothesis, ...]] = {
    "server_fetches_url": (
        Hypothesis(
            pattern="server_fetches_url",
            statement="a query parameter that names a URL is fetched by the server",
            probe="find a parameter whose value looks like a URL or a host",
            refuted_by="the parameter is echoed but never fetched, or is allowlisted",
            weight=1.5,
        ),
        Hypothesis(
            pattern="server_fetches_url",
            statement="an image or link preview endpoint resolves a caller-chosen address",
            probe="/api/preview or a bookmark/unfurl route named in the bundle",
            refuted_by="the route resolves only a fixed allowlist of hosts",
            weight=1.4,
        ),
    ),
    "path_escape": (
        Hypothesis(
            pattern="path_escape",
            statement="a file-serving route accepts a name and resolves it after checking",
            probe="a static or download route with a name parameter",
            refuted_by="the name is canonicalised and prefix-checked after resolution",
            weight=1.4,
        ),
    ),
    "identity_assumed": (
        Hypothesis(
            pattern="identity_assumed",
            statement="an identity header or claim is trusted without an origin check",
            probe="compare an unauthenticated read against the same read with a forged header",
            refuted_by="the header is ignored, or the route answers identically without it",
            weight=1.5,
        ),
        Hypothesis(
            pattern="identity_assumed",
            statement="a route that should require authentication answers without it",
            probe="the route named in the bundle, requested with no credential",
            refuted_by="401 or 403 with a body of its own",
            weight=1.3,
        ),
    ),
    "markup_injection": (
        Hypothesis(
            pattern="markup_injection",
            statement="a reflected parameter reaches the page without contextual encoding",
            probe="a search or error route that echoes a parameter",
            refuted_by="the value arrives encoded for the context it lands in",
            weight=1.2,
        ),
    ),
    "interpreter_receives_data": (
        Hypothesis(
            pattern="interpreter_receives_data",
            statement="a sort, filter or field parameter reaches a query as syntax",
            probe="a listing route with sort/order/filter parameters",
            refuted_by="an unknown sort key is rejected rather than passed through",
            weight=1.3,
        ),
    ),
    "cross_site_authority": (
        Hypothesis(
            pattern="cross_site_authority",
            statement="a redirect parameter accepts a target outside the origin",
            probe="a login or return route with a return_to/next/redirect parameter",
            refuted_by="the target is rewritten to the origin before the redirect",
            weight=1.1,
        ),
    ),
    "work_factor_absent": (
        Hypothesis(
            pattern="work_factor_absent",
            statement="a parameter decides how much work is done without a bound",
            probe="a pageSize or limit parameter, and the largest value the route accepts",
            refuted_by="the route caps the value or rejects the large one",
            weight=1.1,
        ),
    ),
}


def for_pattern(pattern: str) -> tuple[Hypothesis, ...]:
    return HYPOTHESES.get(pattern, ())


def uncovered(patterns: list[str]) -> list[str]:
    """Patterns the corpus can name but a host cannot be asked about."""
    return sorted(p for p in patterns if p not in HYPOTHESES)


def ranked(patterns: list[str]) -> list[Hypothesis]:
    out: list[Hypothesis] = []
    for pattern in patterns:
        out.extend(HYPOTHESES.get(pattern, ()))
    return sorted(out, key=lambda h: -h.weight)
