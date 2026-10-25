"""Storage adapters. One module per database file."""

from kataha.adapters.store.sqlite_cve import SqliteCveStore

__all__ = ["SqliteCveStore"]
