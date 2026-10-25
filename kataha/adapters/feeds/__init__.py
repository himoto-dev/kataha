"""Advisory feed adapters."""

from kataha.adapters.feeds.nvd import NvdFeed
from kataha.adapters.feeds.ghsa import GhsaFeed

__all__ = ["NvdFeed", "GhsaFeed"]
