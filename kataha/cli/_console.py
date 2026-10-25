"""Console setup.

Windows consoles default to a legacy code page, so Japanese titles come out as
mojibake and a finding becomes unreadable exactly when someone is trying to read
it. Reconfiguring stdout once at entry keeps every command honest without asking
each one to remember.
"""

from __future__ import annotations

import sys


def configure() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            # A redirected or closed stream is not worth failing over.
            pass
