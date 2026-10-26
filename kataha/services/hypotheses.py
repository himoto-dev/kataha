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
    "object_substitution": (
        Hypothesis(
            pattern="object_substitution",
            statement="a request body names a type or a class the server instantiates",
            probe="a JSON endpoint that echoes a field of a type the client chose",
            refuted_by="the type is fixed by the route, or an unknown type is rejected",
            weight=1.5,
        ),
        Hypothesis(
            pattern="object_substitution",
            statement="a polymorphic field accepts a sibling type the route did not intend",
            probe="a documented field whose value carries a discriminator",
            refuted_by="the discriminator is validated against one permitted value",
            weight=1.4,
        ),
        Hypothesis(
            pattern="object_substitution",
            statement="a client-supplied object is merged into server state without a key filter",
            probe="an update route that accepts a partial object",
            refuted_by="unknown keys are dropped or rejected rather than merged",
            weight=1.3,
        ),
    ),
    "timing_window": (
        Hypothesis(
            pattern="timing_window",
            statement="a resource is checked once and re-resolved when it is used",
            probe="a route that takes an identifier and then acts on the named object",
            refuted_by="the second step holds the validated object rather than the name",
            weight=1.3,
        ),
        Hypothesis(
            pattern="timing_window",
            statement="a value that must stay constant is read twice and compared loosely",
            probe="a redeem, confirm or complete route that takes a token",
            refuted_by="the comparison is atomic, or the token is single-use and bound",
            weight=1.2,
        ),
    ),
    "sibling_omission": (
        Hypothesis(
            pattern="sibling_omission",
            statement="a check applied to one spelling of a route is absent on a sibling",
            probe="the same resource under its alternate spellings: case, trailing slash, extension, index",
            refuted_by="every spelling answers with the same status and shape",
            weight=1.4,
        ),
    ),
    "error_swallowed": (
        Hypothesis(
            pattern="error_swallowed",
            statement="a failure is reported as success, so a caller acts on a wrong result",
            probe="a route given input it must reject, observing whether the status matches the outcome",
            refuted_by="a rejected input yields a non-success status or leaves state unchanged",
            weight=1.2,
        ),
    ),
    "default_danger": (
        Hypothesis(
            pattern="default_danger",
            statement="an unconfigured default is permissive rather than closed",
            probe="a route with no parameters, or a listing with no filter",
            refuted_by="the default returns an empty set or a refusal",
            weight=1.1,
        ),
    ),
    "state_desync": (
        Hypothesis(
            pattern="state_desync",
            statement="two front ends disagree about the state of one resource",
            probe="the same resource read through two of its documented spellings",
            refuted_by="both spellings report the same state",
            weight=1.1,
        ),
    ),
    "authz_gap": (
        Hypothesis(
            pattern="authz_gap",
            statement="a listing discloses objects the caller should not see",
            probe="a public listing, checking whether every returned object is itself public",
            refuted_by="each listed object is independently fetchable without a credential",
            weight=1.4,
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
