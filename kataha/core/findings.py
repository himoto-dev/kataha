"""A finding, as a set of claims with three-state truth.

The single idea this module enforces: a claim that was not measured is not a
claim that held. `held is None` means "not measured", and any such claim must
appear in `not_established` before the finding may be called measured.

That coupling is the whole point. A report that asserts more than it measured
cannot be constructed here without the author naming what they did not check.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

class Stage(str, Enum):
    """Where a finding sits between an observation and a filed report.

    Ordered. A finding may not skip a stage, because the stages are the checks.
    """

    DISCOVERED = "discovered"
    HYPOTHESISED = "hypothesised"
    MEASURED = "measured"
    REMEDIATED = "remediated"
    SCORED = "scored"
    RENDERED = "rendered"
    SUBMITTED = "submitted"

    @property
    def rank(self) -> int:
        return list(Stage).index(self)

    @property
    def next(self) -> "Stage | None":
        items = list(Stage)
        i = items.index(self)
        return items[i + 1] if i + 1 < len(items) else None

@dataclass(frozen=True)
class Claim:
    """One statement, and whether it was measured.

    `held=None` is not "false". It is "nobody looked". Collapsing the two is the
    mistake this project has made most often, so the type keeps them apart.
    """

    statement: str
    held: bool | None = None
    evidence: str = ""

    @property
    def measured(self) -> bool:
        return self.held is not None

    def __post_init__(self) -> None:
        if self.measured and not self.evidence.strip():
            raise ValueError(
                f"claim measured without evidence: {self.statement!r}"
            )
        if not self.measured and self.evidence.strip():
            raise ValueError(
                f"claim carries evidence but is not measured: {self.statement!r}"
            )

@dataclass
class Finding:
    """A candidate report and everything known about it."""

    id: str
    title: str
    target: str
    claims: list[Claim] = field(default_factory=list)

    platform: str = ""
    programme: str = ""
    cwe: list[str] = field(default_factory=list)

    # What the hypothesis predicts would disprove it. Required before MEASURED:
    # a claim with no refutation condition cannot be measured, only believed.
    refuted_by: str = ""

    # Claims that were deliberately not measured, each with the reason. Must
    # cover every claim whose held is None.
    not_established: list[str] = field(default_factory=list)

    # Set only when the fix was applied and re-measured. Code-shaped findings
    # need it; a configuration finding may legitimately leave it empty.
    remediation: str = ""
    remediation_verified: bool | None = None
    # Some findings have no fix to verify -- a configuration choice, not a code
    # defect. Saying so is required; staying silent is not allowed.
    remediation_skipped_reason: str = ""

    cvss_vector: str = ""
    stage: Stage = Stage.DISCOVERED

    # Filled by the renderer, checked against the target's limits.
    rendered: dict[str, str] = field(default_factory=dict)
    submitted_ref: str = ""
    # The URL the reference resolves at. A reference id alone cannot be followed;
    # the pair is what makes a filed report findable a year later.
    submitted_url: str = ""

    def claim(self, statement: str) -> Claim | None:
        for c in self.claims:
            if c.statement == statement:
                return c
        return None

    @property
    def unmeasured(self) -> list[Claim]:
        return [c for c in self.claims if not c.measured]

    @property
    def held(self) -> list[Claim]:
        return [c for c in self.claims if c.held is True]

    @property
    def refuted(self) -> list[Claim]:
        return [c for c in self.claims if c.held is False]

    # -- persistence ------------------------------------------------------
    # JSON rather than pickle, so a finding can be read by a person and diffed
    # in review. A finding nobody can read is a finding nobody can check.

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "target": self.target,
            "platform": self.platform,
            "programme": self.programme,
            "cwe": list(self.cwe),
            "refuted_by": self.refuted_by,
            "not_established": list(self.not_established),
            "remediation": self.remediation,
            "remediation_verified": self.remediation_verified,
            "remediation_skipped_reason": self.remediation_skipped_reason,
            "cvss_vector": self.cvss_vector,
            "stage": self.stage.value,
            "rendered": dict(self.rendered),
            "submitted_ref": self.submitted_ref,
            "submitted_url": self.submitted_url,
            "claims": [
                {"statement": c.statement, "held": c.held, "evidence": c.evidence}
                for c in self.claims
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return cls(
            id=data["id"],
            title=data["title"],
            target=data["target"],
            claims=[Claim(**c) for c in data.get("claims", [])],
            platform=data.get("platform", ""),
            programme=data.get("programme", ""),
            cwe=list(data.get("cwe", [])),
            refuted_by=data.get("refuted_by", ""),
            not_established=list(data.get("not_established", [])),
            remediation=data.get("remediation", ""),
            remediation_verified=data.get("remediation_verified"),
            remediation_skipped_reason=data.get("remediation_skipped_reason", ""),
            cvss_vector=data.get("cvss_vector", ""),
            stage=Stage(data.get("stage", Stage.DISCOVERED.value)),
            rendered=dict(data.get("rendered", {})),
            submitted_ref=data.get("submitted_ref", ""),
            submitted_url=data.get("submitted_url", ""),
        )

    @property
    def severity(self) -> str:
        """Derived from the vector, never stored. A stored severity drifts."""
        if not self.cvss_vector.strip():
            return "unscored"
        from kataha.core import cvss as _cvss

        return _cvss.score(self.cvss_vector).severity
