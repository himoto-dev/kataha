"""Source forges: the patches an advisory points at."""

from __future__ import annotations

from kataha.adapters.forge.github import GitHubForge

REGISTRY = {"github": GitHubForge}


def build(name: str = "github", **kwargs):
    try:
        cls = REGISTRY[name]
    except KeyError:
        raise ValueError("unknown forge " + repr(name)) from None
    return cls(**kwargs)
