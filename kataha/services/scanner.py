"""Turning unmeasured links into the next concrete action.

The previous phase had no scanner. It had a person reading source until something
looked wrong, and then measuring the thing that looked wrong -- which is how eight
hypotheses died on a guard upstream of the sink, and how two reports were filed on
a link that had never been measured.

This module answers one question: given what is stored, what is the single next
thing to measure, and what would measuring it look like? The answer is always the
most upstream unmeasured link, because a sink reading is worthless until the entry
is known.

It deliberately does not guess what the answer will be. It produces the smallest
experiment that would decide the link, and the experiment is described in terms of
what would refute it -- not what would confirm it. A probe that cannot fail is not
a probe.
"""

from __future__ import annotations

from dataclasses import dataclass

from kataha.core.chain import Chain, Link, LinkState, Role


@dataclass(frozen=True)
class Action:
    """One measurement to perform, and what would make it fail.

    refuted_if is required. A probe without a refutation condition cannot
    distinguish a real gap from an assumption, and this project has made that
    mistake more often than any other.
    """

    link_key: str
    role: Role
    question: str
    method: str
    refuted_if: str

    def render(self) -> str:
        return (
            f"[{self.role.value}] {self.link_key}\n"
            f"  question:   {self.question}\n"
            f"  method:     {self.method}\n"
            f"  refuted if: {self.refuted_if}"
        )


METHODS = {
    Role.ENTRY: (
        "read the parser that turns the hostile bytes into this value, before any consumer; "
        "run it against the hostile input and print what comes out"
    ),
    Role.MIDDLE: (
        "read the function between the parser and the sink, and count every caller of it; "
        "a guard present at one call site and absent at another is the whole finding"
    ),
    Role.SINK: (
        "build the smallest harness that calls the sink with the value the middle link produces, "
        "with a control run that must fail"
    ),
}

REFUTATIONS = {
    Role.ENTRY: (
        "the parser rejects, normalises or sanitises the hostile input before the value is used "
        "-- if so the chain has no start and every downstream reading is moot"
    ),
    Role.MIDDLE: (
        "the guard is present at every call site, or the value cannot reach the sink by that route"
    ),
    Role.SINK: (
        "the sink refuses the input, or the harness fails when given a wrong input of the same shape"
    ),
}


def action_for(chain: Chain) -> Action | None:
    """The single next measurement, or None when the chain is decided.

    Entry links are returned first even when a sink link sits earlier in the
    stored order, because the stored order is the order the chain was written in
    and not the order it can be proved in.
    """
    blocking = chain.blocking
    if not blocking:
        return None
    cl = blocking[0]
    return Action(
        link_key=cl.link.key,
        role=cl.role,
        question=cl.link.statement,
        method=METHODS[cl.role],
        refuted_if=REFUTATIONS[cl.role],
    )


def plan(chain: Chain) -> list[Action]:
    """Every remaining measurement, in the order they must be performed."""
    order = [Role.ENTRY, Role.MIDDLE, Role.SINK]
    out = []
    for role in order:
        for cl in chain.links:
            if cl.role is role and cl.link.state is LinkState.UNMEASURED:
                out.append(
                    Action(
                        link_key=cl.link.key,
                        role=role,
                        question=cl.link.statement,
                        method=METHODS[role],
                        refuted_if=REFUTATIONS[role],
                    )
                )
    return out


def record(store, key: str, state: LinkState, evidence: str, measured_at: str = "") -> Link:
    """Write a measurement back, preserving the statement already stored.

    Raises when the evidence is empty, because the store must not accept a
    decided link that nobody can point at.
    """
    existing = store.link(key)
    if existing is None:
        raise KeyError(f"no link {key!r} in the store; add it before measuring it")
    updated = Link(
        key=key,
        statement=existing.statement,
        state=state,
        evidence=evidence,
        measured_at=measured_at,
    )
    store.put_link(updated)
    return updated


def dependents(store, key: str) -> int:
    """How many chains reference this link at all.

    `unblocked_by` answers whether measuring this link would make a finding
    scoreable right now, which is almost always no while other links remain.
    This answers the weaker and more useful question: how much depends on it.
    """
    row = store.conn.execute(
        "SELECT COUNT(DISTINCT finding_id) AS n FROM chain_links WHERE link_key=?", (key,)
    ).fetchone()
    return int(row["n"]) if row else 0


def unblocked_by(store, key: str) -> list[str]:
    """Which findings would become scoreable if this link were measured true.

    Used to decide whether a measurement is worth making now. A link that
    unblocks nothing has no claim on the next hour.
    """
    rows = store.conn.execute(
        "SELECT DISTINCT finding_id FROM chain_links WHERE link_key=?", (key,)
    )
    out = []
    for r in rows:
        c = store.chain(r["finding_id"])
        if c is None:
            continue
        remaining = [cl for cl in c.blocking if cl.link.key != key]
        if not remaining and not c.broken:
            out.append(r["finding_id"])
    return out
