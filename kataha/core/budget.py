"""A wall-clock budget for work that runs outside the round.

The measured problem: of 51 background jobs this project has run, nine exceeded ten
minutes and the longest ran 1,572 seconds. Waiting on those is not work, and a round that
waits is a round that produced nothing.

So the budget is explicit and small, and a job that exceeds it is killed rather than
awaited. The number is a policy, not a preference: it is the point past which the round
should stop waiting and record what it has.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

# Measured from 51 real jobs. 600s covers 42 of them; the remaining nine were
# either long sweeps that should have been chunked or jobs that were stuck.
DEFAULT_BUDGET_S = 600.0

# No single wait should block the round for longer than this, whatever the budget.
MAX_SINGLE_WAIT_S = 240.0

@dataclass
class Budget:
    """Time allowed for one piece of background work."""

    seconds: float = DEFAULT_BUDGET_S
    started: float = field(default_factory=time.monotonic)
    _waited: float = 0.0

    def __post_init__(self) -> None:
        if self.seconds <= 0:
            raise ValueError(f"budget must be positive: {self.seconds}")

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started

    @property
    def remaining(self) -> float:
        return max(0.0, self.seconds - self.elapsed)

    @property
    def exhausted(self) -> bool:
        return self.remaining <= 0.0

    def next_wait_ms(self) -> int:
        """How long to block on the next poll, or 0 when the budget is spent.

        Never returns more than MAX_SINGLE_WAIT_S, so a single wait cannot swallow
        a whole round even when the budget is large.
        """
        if self.exhausted:
            return 0
        return int(min(self.remaining, MAX_SINGLE_WAIT_S) * 1000)

    def record_wait(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("negative wait")
        self._waited += seconds

    @property
    def waited(self) -> float:
        return self._waited

    def verdict(self, status: str) -> str:
        """What to do with a job, given its status and this budget."""
        if status in ("completed", "failed", "killed"):
            return "collect"
        if self.exhausted:
            return "kill"
        return "wait"
