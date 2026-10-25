"""Platform adapters: bounty programme and scope ingest.

Adapters are looked up by name through :func:`build` so callers stay free of
concrete imports (ARCHITECTURE.md section 1). A platform that needs a credential
raises ConfigError when it is missing -- it must never silently degrade to
"no programmes", because an empty list reads as "nothing to hunt" rather than
"not configured".
"""

from __future__ import annotations

from kataha.adapters.platforms.bugcrowd import Bugcrowd
from kataha.adapters.platforms.hackerone import HackerOne
from kataha.adapters.platforms.intigriti import Intigriti
from kataha.adapters.platforms.yeswehack import YesWeHack

REGISTRY = {
    "hackerone": HackerOne,
    "bugcrowd": Bugcrowd,
    "intigriti": Intigriti,
    "yeswehack": YesWeHack,
}

# Platforms whose programmes pay a bounty. The no-reward ones are deliberately
# absent: we only ingest what can produce a payout.
BOUNTY_PLATFORMS = tuple(REGISTRY)


def build(name: str, **kwargs) -> object:
    """Construct a platform adapter by name."""
    try:
        cls = REGISTRY[name]
    except KeyError:
        raise KeyError(
            f"unknown platform {name!r}; known: {', '.join(sorted(REGISTRY))}"
        ) from None
    return cls(**kwargs)


__all__ = ["REGISTRY", "BOUNTY_PLATFORMS", "build", "Bugcrowd", "HackerOne",
           "Intigriti", "YesWeHack"]
