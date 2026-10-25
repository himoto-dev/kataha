"""Storage ports. Two stores, deliberately separate -- see ARCHITECTURE.md s5."""

from __future__ import annotations

from typing import Iterator, Protocol

from kataha.core.models import Advisory, AnalogTarget, Finding


class HuntStore(Protocol):
    """Authoritative hunt state. Not rebuildable; back this up."""

    def add_finding(self, finding: Finding) -> tuple[int, bool]: ...

    def get_finding(self, finding_id: int) -> Finding | None: ...

    def iter_findings(
        self, status: str | None = None, limit: int | None = None
    ) -> Iterator[Finding]: ...

    def set_status(self, finding_id: int, status: str, reason: str | None = None) -> None: ...

    def counts(self) -> dict[str, int]:
        """Rows per status, plus precision inputs. Used by every round report."""
        ...


class AdvisoryStore(Protocol):
    """Derived corpus. Deleting it costs a re-ingest and nothing else."""

    def upsert(self, advisory: Advisory) -> None: ...

    def set_patterns(self, ident: str, scored: list[tuple[str, float]]) -> None: ...

    def get(self, ident: str) -> Advisory | None: ...

    def iter_by_pattern(
        self, pattern: str, limit: int | None = None
    ) -> Iterator[Advisory]: ...

    def pattern_counts(self) -> dict[str, int]: ...

    def add_target(self, target: AnalogTarget) -> tuple[int, bool]: ...

    def open_targets(self, repo: str | None = None, limit: int = 50) -> list[AnalogTarget]: ...

    def close(self) -> None: ...
