"""Passive reconnaissance sources.

Everything here reads a public third-party record. None of it sends a request to
the target, which is why enumeration can run before any probing decision is made.
"""

from __future__ import annotations

from kataha.adapters.recon.crtsh import CrtSh

REGISTRY = {"crtsh": CrtSh}


def build(name: str, **kwargs):
    try:
        cls = REGISTRY[name]
    except KeyError:
        raise ValueError(f"unknown recon source {name!r}; have {sorted(REGISTRY)}") from None
    return cls(**kwargs)
