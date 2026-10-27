"""The discovery-to-submission pipeline, as gates rather than prose.

Eight stages, and each transition has a gate. The gate is the point: a finding
cannot be called measured while a claim is unmeasured and undeclared, cannot be
scored without a vector that parses, cannot be rendered without meeting the
target's limits, and cannot be submitted without a reference back.

Autonomy here means the machine advances a finding as far as the evidence
allows and then names exactly what is missing. It does not mean the machine
decides the evidence is good enough.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from kataha.core import cvss
from kataha.core.findings import Claim, Finding, Stage

@dataclass(frozen=True)
class Field:
    """One box on a submission form."""

    name: str
    limit: int = 0          # 0 means no limit
    required: bool = True

@dataclass(frozen=True)
class Target:
    """A submission destination and the shape it demands."""

    name: str
    fields: tuple[Field, ...]

    def field(self, name: str) -> Field | None:
        for f in self.fields:
            if f.name == name:
                return f
        return None

# The two destinations this project actually files to.
GITHUB_ADVISORY = Target(
    name="github-advisory",
    fields=(
        Field("summary"),
        Field("description", limit=65535),
        Field("severity"),
        Field("cwe_ids"),
        Field("vulnerabilities"),
    ),
)

INTIGRITI = Target(
    name="intigriti",
    fields=(
        Field("title"),
        Field("type"),
        Field("cwe"),
        Field("severity_vector"),
        Field("poc", limit=30000),
        Field("impact", limit=15000),
        Field("fix", limit=15000),
    ),
)

TARGETS = {t.name: t for t in (GITHUB_ADVISORY, INTIGRITI)}

def gate(finding: Finding, stage: Stage, target: Target | None = None) -> list[str]:
    """Reasons the finding may not be at `stage`. Empty means it may."""
    reasons: list[str] = []

    if stage.rank >= Stage.HYPOTHESISED.rank:
        if not finding.claims:
            reasons.append("no claims: a finding with nothing asserted is a note")
        if not (finding.refuted_by or "").strip():
            reasons.append(
                "no refutation condition: a claim that cannot be disproved "
                "cannot be measured, only believed"
            )

    if stage.rank >= Stage.MEASURED.rank:
        if not finding.held:
            reasons.append(
                "no claim was measured true: held is False or None for every claim"
            )
        missing = [
            c.statement for c in finding.unmeasured
            if c.statement not in finding.not_established
        ]
        for statement in missing:
            reasons.append(
                f"unmeasured claim is not declared in not_established: {statement!r}"
            )

    if stage.rank >= Stage.REMEDIATED.rank:
        if finding.remediation_verified is True:
            pass
        elif (finding.remediation_skipped_reason or "").strip():
            pass
        else:
            reasons.append(
                "no remediation and no reason for skipping it: either verify a fix "
                "or say why this class of finding does not have one"
            )

    if stage.rank >= Stage.SCORED.rank:
        if not (finding.cvss_vector or "").strip():
            reasons.append("no cvss vector")
        else:
            try:
                cvss.score(finding.cvss_vector)
            except cvss.VectorError as exc:
                reasons.append(f"cvss vector does not parse: {exc}")

    if stage.rank >= Stage.RENDERED.rank:
        if target is None:
            reasons.append("no submission target named, so nothing can be rendered")
        else:
            reasons.extend(render_reasons(finding, target))

    if stage.rank >= Stage.SUBMITTED.rank:
        if not (finding.submitted_ref or "").strip():
            reasons.append(
                "no submission reference: without one the report cannot be found "
                "again, and a report that cannot be found was not filed"
            )

    return reasons

def render_reasons(finding: Finding, target: Target) -> list[str]:
    """Reasons the rendered fields do not satisfy the target."""
    reasons: list[str] = []
    for f in target.fields:
        value = finding.rendered.get(f.name) or ""
        if not value.strip():
            if f.required:
                reasons.append(f"{target.name}: field {f.name!r} is empty")
            continue
        if f.limit and len(value) > f.limit:
            reasons.append(
                f"{target.name}: field {f.name!r} is {len(value)} characters, "
                f"limit is {f.limit}"
            )
    extra = set(finding.rendered) - {f.name for f in target.fields}
    for name in sorted(extra):
        reasons.append(f"{target.name}: field {name!r} is not on this form")
    return reasons

@dataclass
class Advance:
    """What happened when a finding was pushed forward."""

    finding: Finding
    reached: Stage
    blocked_at: Stage | None
    reasons: list[str] = field(default_factory=list)

    @property
    def moved(self) -> bool:
        return self.reached.rank > self.finding.stage.rank

def advance(finding: Finding, target: Target | None = None) -> Advance:
    """Move the finding forward while every gate passes, then stop and say why.

    Never skips a stage. Never sets a stage whose gate failed. The returned
    reasons describe the first stage that refused, which is the only useful
    thing to tell an operator.
    """
    current = finding.stage
    while True:
        nxt = current.next
        if nxt is None:
            return Advance(finding=finding, reached=current, blocked_at=None)
        reasons = gate(finding, nxt, target)
        if reasons:
            finding.stage = current
            return Advance(finding=finding, reached=current, blocked_at=nxt,
                           reasons=reasons)
        current = nxt
        finding.stage = current

def summarise(finding: Finding, target: Target | None = None) -> str:
    """One line per stage: pass or the first reason it refuses."""
    lines = []
    for stage in Stage:
        reasons = gate(finding, stage, target)
        if reasons:
            lines.append(f"{stage.value:<14} BLOCKED  {reasons[0]}")
        else:
            lines.append(f"{stage.value:<14} ok")
    return "\n".join(lines)
