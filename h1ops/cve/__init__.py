"""Deprecated shim. The CVE machinery now lives in :mod:`kataha`.

Kept so older probes keep importing. New code must not import from here.
See ARCHITECTURE.md section 3 for the migration posture.
"""

from kataha.core.taxonomy import PATTERNS, Pattern, classify_cwe, classify_text

__all__ = ["PATTERNS", "Pattern", "classify_cwe", "classify_text"]
