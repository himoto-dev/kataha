"""Per-program operating rules: rate ceiling, daily submission cap, action guard."""

from __future__ import annotations

from dataclasses import dataclass

from .config import Config
from .store import Store


class PolicyViolation(Exception):
    """Raised before an action that the local policy forbids."""


@dataclass
class Decision:
    allowed: bool
    reason: str
    remaining_today: int


class Policy:
    def __init__(self, cfg: Config, store: Store) -> None:
        self.cfg = cfg
        self.store = store

    def check_submission(self, handle: str) -> Decision:
        cap = self.cfg.daily_cap_for(handle)
        used = self.store.submissions_today(handle)
        remaining = max(cap - used, 0)
        if remaining == 0:
            return Decision(False, f"daily submission cap reached for {handle} ({used}/{cap})", 0)
        return Decision(True, f"{remaining} of {cap} submissions left today", remaining)

    def require_submission(self, handle: str) -> Decision:
        decision = self.check_submission(handle)
        if not decision.allowed:
            raise PolicyViolation(decision.reason)
        return decision

    def rate_for(self, handle: str | None) -> tuple[float, int]:
        rate = self.cfg.rate_for(handle)
        return rate.requests_per_second, rate.burst

    def describe(self, handle: str | None = None) -> dict:
        rate = self.cfg.rate_for(handle)
        return {
            "handle": handle or "global",
            "requests_per_second": rate.requests_per_second,
            "burst": rate.burst,
            "daily_cap": self.cfg.daily_cap_for(handle),
            "dry_run": self.cfg.safety.dry_run,
            "notes": self.cfg.program(handle).notes if handle else "",
        }
