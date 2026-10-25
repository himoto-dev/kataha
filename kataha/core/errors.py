"""Error types shared across layers."""

from __future__ import annotations


class KatahaError(Exception):
    """Base for every error this package raises deliberately."""


class ConfigError(KatahaError):
    """Configuration is missing or contradictory."""


class AdapterError(KatahaError):
    """An adapter could not complete its I/O."""


class OfflineMiss(AdapterError):
    """Offline mode was requested and the cache does not hold the answer."""


class InvariantViolation(KatahaError):
    """A documented invariant was about to be broken.

    Raised instead of silently writing inconsistent state -- see the invariants
    in ARCHITECTURE.md section 6.
    """
