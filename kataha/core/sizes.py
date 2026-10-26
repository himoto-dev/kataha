"""A recorded size is either a measurement or a lower bound.

The probe store has a column called bytes_read, and for thirteen source maps it held
20000 -- which is the cap this project reads with, not the size of anything. A number
that means "at least this much, and I stopped" was being read as "this much".

This module exists so the two cannot be confused again: a Size knows the cap it was
taken under, and says so.
"""

from __future__ import annotations

from dataclasses import dataclass

@dataclass(frozen=True)
class Size:
    """A byte count together with the cap it was read under."""

    bytes_read: int
    cap: int

    def __post_init__(self) -> None:
        if self.bytes_read < 0:
            raise ValueError(f"negative byte count: {self.bytes_read}")
        if self.cap <= 0:
            raise ValueError(f"cap must be positive: {self.cap}")

    @property
    def is_lower_bound(self) -> bool:
        """True when the read stopped at the cap, so the real size is unknown."""
        return self.bytes_read >= self.cap

    @property
    def measured(self) -> bool:
        """True when the number is the object's size rather than the reader's limit."""
        return not self.is_lower_bound

    def describe(self) -> str:
        if self.is_lower_bound:
            return f">= {self.bytes_read} (read cap {self.cap}; real size unknown)"
        return f"{self.bytes_read} bytes"
