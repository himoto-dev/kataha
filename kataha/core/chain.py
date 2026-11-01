"""A finding as a chain of links, where the weakest link bounds what may be claimed.

Both reports this project filed were closed Informative for the same reason, and
the reason was visible in the record before submission:

    932003  not_established: "the route by which a foreign page reaches the
            server view was not measured"       -> cvss_vector said AV:N/AC:L/PR:N
    932090  not_established: "whether the server accepts a name containing a
            slash was not measured"             -> cvss_vector said AV:N/AC:H/PR:N

Each record named its own decisive gap, and each carried a network vector that
assumed the gap was closed. The Finding type could not catch it because
not_established was a list and cvss_vector was a string, with nothing relating
them.

This module makes the relation structural. A finding is a chain of links from an
attacker-controlled input to a sink. Each link is measured true, measured false,
or unmeasured. An unmeasured link blocks the score, because a score is a claim
about a path, and a path with an unmeasured step is not a path.

The rule is deliberately blunt: it is cheaper to refuse to score a real finding
and be asked why, than to score an unreal one and be told why.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class LinkState(str, Enum):
    """What is known about one step of a chain.

    UNMEASURED is not "probably true". It is "nobody looked", and it is the
    state that produced both Informative outcomes.
    """

    MEASURED_TRUE = "measured_true"
    MEASURED_FALSE = "measured_false"
    UNMEASURED = "unmeasured"

    @property
    def decided(self) -> bool:
        return self is not LinkState.UNMEASURED


class Role(str, Enum):
    """Where a link sits between the attacker and the damage.

    The role exists to order work, not to weight severity. ENTRY links come
    first because every refutation in this project's history -- eight of them in
    one phase -- was a guard upstream of a sink that looked unguarded. Reading
    the sink tells you nothing until you know what reaches it.
    """

    ENTRY = "entry"
    MIDDLE = "middle"
    SINK = "sink"


@dataclass(frozen=True)
class Link:
    """One measured step, reusable across chains.

    Links are stored once and referenced, because the same measurement answers
    the same question in several findings. The key is a stable identifier so a
    link measured in one investigation is not re-measured in the next.
    """

    key: str
    statement: str
    state: LinkState = LinkState.UNMEASURED
    evidence: str = ""
    measured_at: str = ""

    def __post_init__(self) -> None:
        if self.state.decided and not self.evidence.strip():
            raise ValueError(
                f"link {self.key!r} is decided without evidence: {self.statement!r}"
            )
        if self.state is LinkState.UNMEASURED and self.evidence.strip():
            raise ValueError(
                f"link {self.key!r} is unmeasured but carries evidence; "
                "a measurement without a state is a note, not a link"
            )

    @property
    def carries_attacker_input(self) -> bool:
        """Whether the attacker's data moves across this link.

        An unmeasured link that carries attacker input is the specific failure
        that closed both reports, so it is singled out rather than treated as
        one gap among equals.
        """
        return self.key.startswith("entry.")


@dataclass
class ChainLink:
    """A link's position in one particular chain."""

    link: Link
    role: Role


@dataclass
class Chain:
    """An ordered path from an attacker-controlled input to a sink."""

    finding_id: str
    title: str
    links: list[ChainLink] = field(default_factory=list)

    def add(self, link: Link, role: Role) -> "Chain":
        self.links.append(ChainLink(link=link, role=role))
        return self

    @property
    def broken(self) -> list[ChainLink]:
        """Links measured false. Any one of these means there is no chain."""
        return [cl for cl in self.links if cl.link.state is LinkState.MEASURED_FALSE]

    @property
    def blocking(self) -> list[ChainLink]:
        """Unmeasured links, entry first.

        This is the work queue. The first element is always the next thing to
        measure, and it is always the most upstream thing left unknown.
        """
        order = {Role.ENTRY: 0, Role.MIDDLE: 1, Role.SINK: 2}
        return sorted(
            (cl for cl in self.links if cl.link.state is LinkState.UNMEASURED),
            key=lambda cl: order[cl.role],
        )

    @property
    def complete(self) -> bool:
        """Every link decided, none false."""
        return not self.broken and not self.blocking

    def scoreable(self) -> tuple[bool, str]:
        """Whether a severity may be attached, and why not if not.

        The returned reason is written to be pasted into a report, because the
        point of refusing is to make the gap legible to whoever asks.
        """
        if not self.links:
            return False, "the chain has no links, so there is nothing to score"
        # A chain must reach a sink. Without this, a chain of two measured entry
        # links reports itself scoreable because nothing is unmeasured — and the
        # damage was never described. Found while measuring the external-storage
        # chain, where entry and middle were true and the sink was missing.
        if not any(cl.role is Role.SINK for cl in self.links):
            return False, (
                "the chain has no sink link, so nothing describes the damage; "
                "a measured path to nowhere is not a finding"
            )
        if self.broken:
            names = ", ".join(cl.link.key for cl in self.broken)
            return False, f"the chain is broken at: {names}"
        if self.blocking:
            names = ", ".join(cl.link.key for cl in self.blocking)
            return False, (
                f"unmeasured links remain: {names}. A score is a claim about a "
                "path, and a path with an unmeasured step is not a path"
            )
        return True, ""


# -- the compatibility gate ------------------------------------------------

_NETWORK_ASSUMPTIONS = ("AC:L", "PR:N")


def audit_stored_finding(data: dict) -> list[str]:
    """Reasons a stored finding's vector is not supported by its own record.

    This works on the existing JSON shape rather than on a Chain, so it can be
    run over every finding already on disk without migrating anything. It asks
    one question: does the vector assume a network entry that the record itself
    says was never measured?

    The two reports closed Informative both answer yes. This function exists so
    that the next one cannot be filed without the answer being visible.
    """
    reasons: list[str] = []
    vector = (data.get("cvss_vector") or "").strip()
    gaps = [g for g in (data.get("not_established") or []) if str(g).strip()]
    if not vector or not gaps:
        return reasons

    assumes_network = [a for a in _NETWORK_ASSUMPTIONS if a in vector]
    if assumes_network:
        reasons.append(
            "the vector assumes " + " and ".join(assumes_network) +
            f" while not_established lists {len(gaps)} unmeasured item(s); "
            "the first is: " + str(gaps[0])[:200]
        )
    return reasons
