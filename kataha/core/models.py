"""Domain models.

Plain dataclasses with no behaviour that touches the outside world. Serialising
to JSON, storing to SQLite, and rendering to markdown all live elsewhere, so
these stay stable when storage changes.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]

    @classmethod
    def parse(cls, value: str | None) -> "Severity":
        try:
            return cls((value or "info").strip().lower())
        except ValueError:
            return cls.INFO


class FindingStatus(str, Enum):
    """Where a finding sits between raw observation and a filed report.

    The distinction that matters: CANDIDATE has no demonstrated reachability and
    is never counted. Only CONFIRMED and REPORTED are findings.
    """

    # A row that records what the hunt did rather than what it found. The
    # legacy database mixed these with findings, which made precision
    # meaningless: process notes counted as results.
    JOURNAL = "journal"
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"
    REPORTED = "reported"
    REJECTED = "rejected"

    @property
    def counts_as_finding(self) -> bool:
        return self in (FindingStatus.CONFIRMED, FindingStatus.REPORTED)


class RejectReason(str, Enum):
    """Why something was dropped. Kept enumerated so precision is computable."""

    ALREADY_FIXED = "already_fixed"
    NOT_REACHABLE = "not_reachable"
    ROBUST = "robust"
    DESIGN_INTENT = "design_intent"
    MISCONFIG = "misconfig"
    NOT_A_VULN = "not_a_vuln"
    DUPLICATE = "duplicate"


@dataclass(frozen=True)
class FixCommit:
    """A commit that fixed an advisory. The payload of the whole CVE pipeline:

    the diff tells us which sibling path was missed."""

    repo: str
    sha: str
    url: str = ""
    tagged: bool = False


@dataclass
class Advisory:
    ident: str
    source: str = "nvd"
    summary: str = ""
    cwes: list[str] = field(default_factory=list)
    published: float | None = None
    modified: float | None = None
    cvss: float | None = None
    severity: Severity = Severity.INFO
    products: list[dict] = field(default_factory=list)
    refs: list[dict] = field(default_factory=list)
    fix_commits: list[FixCommit] = field(default_factory=list)
    patterns: list[tuple[str, float]] = field(default_factory=list)

    @property
    def has_fix(self) -> bool:
        return bool(self.fix_commits)


@dataclass
class AnalogTarget:
    """A place worth looking, derived from a pattern seen in past advisories.

    `hypothesis` is written as a falsifiable statement because a brief that
    cannot be wrong cannot be tested.
    """

    pattern: str
    repo: str
    hypothesis: str
    path: str | None = None
    evidence: str = ""
    source_cves: list[str] = field(default_factory=list)
    score: float = 0.0
    status: str = "open"
    id: int | None = None


@dataclass
class Evidence:
    """What proves a claim. Command, output digest, and when it was captured."""

    kind: str
    command: str = ""
    output: str = ""
    captured_at: float = field(default_factory=time.time)
    note: str = ""


@dataclass
class Finding:
    """A hunted defect, with the evidence needed to defend every claim."""

    title: str
    target: str
    vuln_class: str
    severity: Severity = Severity.INFO
    status: FindingStatus = FindingStatus.CANDIDATE
    pattern: str | None = None
    summary: str = ""
    detail: str = ""
    impact: str = ""
    # Version range claims must cite the git evidence that produced them.
    affected_versions: str = ""
    version_evidence: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    reject_reason: RejectReason | None = None
    created_at: float = field(default_factory=time.time)
    id: int | None = None

    def require_confirmed(self) -> None:
        """Guard used before a finding is counted or reported."""
        from kataha.core.errors import InvariantViolation as _IV

        if self.status is not FindingStatus.CONFIRMED and self.status is not FindingStatus.REPORTED:
            raise _IV(f"finding {self.title!r} is {self.status.value}, not confirmed")
        if not self.evidence:
            raise _IV(f"finding {self.title!r} has no evidence")
        if not self.affected_versions:
            raise _IV(f"finding {self.title!r} has no version range")
