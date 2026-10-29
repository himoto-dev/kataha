"""Render a filing packet: everything needed to submit one finding.

The measured problem this addresses: five findings are written and verified and none has
been filed. The bottleneck stopped being discovery, and a paragraph asking someone to go
and find the right field on the right page is not an action -- it is a reminder.

A packet states the destination, the exact text for each field with its length against the
target's limit, what was established, and what blocks submission. If something blocks, the
packet says so instead of pretending the finding is ready.
"""

from __future__ import annotations

from dataclasses import dataclass

from kataha.core.findings import Finding, Stage
from kataha.services import pipeline

# Inline code marker, named so the table rows stay readable.
B = chr(96)

# Where a finding for this platform is filed. The GitHub one is a form because the API
# refuses third-party advisory creation; that refusal is recorded, not worked around.
DESTINATIONS = {
    "github": ("GitHub Security Advisory",
               "https://github.com/{programme}/security/advisories/new"),
    "intigriti": ("Intigriti",
                  "https://app.intigriti.com/programs/{programme}/detail"),
}


@dataclass(frozen=True)
class Packet:
    finding: Finding
    target: pipeline.Target | None
    destination: str
    url: str
    reached: Stage
    blocked_at: Stage | None
    reasons: list[str]

    @property
    def ready(self) -> bool:
        """True only when nothing but the submission itself is missing."""
        return self.blocked_at is Stage.SUBMITTED or self.blocked_at is None


def _target_for(finding: Finding) -> pipeline.Target | None:
    if finding.platform == "intigriti":
        return pipeline.INTIGRITI
    if finding.platform == "github":
        return pipeline.GITHUB_ADVISORY
    return None


def build(finding: Finding, target: pipeline.Target | None = None) -> Packet:
    resolved = target or _target_for(finding)
    name, template = DESTINATIONS.get(
        finding.platform, ("unknown destination", ""))
    url = template.format(programme=finding.programme) if template else ""
    result = pipeline.advance(finding, resolved)
    return Packet(
        finding=finding, target=resolved, destination=name, url=url,
        reached=result.reached, blocked_at=result.blocked_at,
        reasons=result.reasons,
    )

def render(packet: Packet) -> str:
    f = packet.finding
    out: list[str] = []
    add = out.append

    add("# " + f.title)
    add("")
    add("| | |")
    add("|---|---|")
    add("| Programme | " + B + (f.programme or "-") + B + " (" + (f.platform or "-") + ") |")
    add("| Target | " + B + f.target + B + " |")
    if f.severity:
        add("| Severity | **" + f.severity + "** |")
    else:
        add("| Severity | *withdrawn - no score* |")
    if f.cvss_vector:
        add("| Vector | " + B + f.cvss_vector + B + " |")
    if f.cwe:
        add("| CWE | " + ", ".join(f.cwe) + " |")
    add("| Stage | " + packet.reached.value + " |")
    add("| Ready to file | " + ("**yes**" if packet.ready else "**no**") + " |")
    add("")

    add("## Where it goes")
    add("")
    add(packet.destination)
    if packet.url:
        add("")
        add("```")
        add(packet.url)
        add("```")
    add("")

    if packet.blocked_at is not None and not packet.ready:
        add("## Blocked at " + packet.blocked_at.value)
        add("")
        for reason in packet.reasons:
            add("- " + reason)
        add("")

    add("## Fields")
    add("")
    if packet.target is None:
        add("_No submission target resolved, so there is nothing to paste._")
    else:
        add("| field | chars | limit | |")
        add("|---|---|---|---|")
        for spec in packet.target.fields:
            value = f.rendered.get(spec.name, "")
            if not value.strip():
                add("| " + B + spec.name + B + " | 0 | " + str(spec.limit or "-") + " | **empty** |")
                continue
            used = len(value)
            flag = "ok" if (not spec.limit or used <= spec.limit) else "**over**"
            add("| " + B + spec.name + B + " | " + str(used) + " | " + str(spec.limit or "-") + " | " + flag + " |")
        add("")
        for spec in packet.target.fields:
            value = f.rendered.get(spec.name, "")
            if not value.strip():
                continue
            add("### " + spec.name)
            add("")
            add("```")
            add(value)
            add("```")
            add("")

    add("## What was established")
    add("")
    for claim in f.held:
        add("- **" + claim.statement + "**")
        add("  - evidence: " + claim.evidence)
    add("")

    refuted = f.refuted
    if refuted:
        add("## What was refuted")
        add("")
        for claim in refuted:
            add("- NOT: " + claim.statement)
            add("  - " + claim.evidence)
        add("")

    if f.not_established:
        add("## What was not established")
        add("")
        for statement in f.not_established:
            add("- " + statement)
        add("")

    if f.remediation_verified is True:
        add("## Fix")
        add("")
        add(f.remediation)
        add("")
        add("Verified by re-measuring after the fix.")
        add("")
    elif f.remediation_skipped_reason:
        add("## Fix")
        add("")
        add(f.remediation_skipped_reason)
        add("")

    return "\n".join(out)
