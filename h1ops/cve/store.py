"""Deprecated shim -> :mod:`kataha.adapters.store.sqlite_cve`."""

from kataha.adapters.store.sqlite_cve import SqliteCveStore as CveStore

__all__ = ["CveStore"]
