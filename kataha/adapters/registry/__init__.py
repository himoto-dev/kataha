"""Package registries: what version the world is actually running.

An advisory's "no patched version" field describes its own bookkeeping, not the
package. Asking PyPI or npm what the latest release is answers the question the
finding depends on: is the current release still inside the vulnerable range?
"""

from __future__ import annotations

from kataha.adapters.registry.json_registry import JsonRegistry

REGISTRY = {"json": JsonRegistry}


def build(name: str = "json", **kwargs) -> JsonRegistry:
    try:
        cls = REGISTRY[name]
    except KeyError:
        raise ValueError(f"unknown registry {name!r}; have {sorted(REGISTRY)}") from None
    return cls(**kwargs)
