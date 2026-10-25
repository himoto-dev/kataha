"""Subprocess helper with the properties a scanner needs.

Three things matter when a scanner shells out: a hard timeout, no shell
interpolation of target-derived strings, and an exit status that distinguishes
"the tool said no" from "the tool did not run". A scanner that cannot tell those
apart records false negatives as clean results.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass


@dataclass
class Result:
    argv: list[str]
    code: int | None
    stdout: str
    stderr: str
    seconds: float
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.code == 0

    @property
    def ran(self) -> bool:
        """True when the process actually started, whatever it returned."""
        return self.code is not None or self.timed_out


def which(name: str) -> str | None:
    return shutil.which(name)


def run(
    argv: list[str],
    timeout: float = 60.0,
    stdin_text: str | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> Result:
    """Run argv without a shell.

    No shell means a hostname containing a semicolon stays a hostname. That is
    not a nicety: scope checking happens on strings, and a string that reaches a
    shell stops being the string that was checked.
    """
    started = time.time()
    try:
        proc = subprocess.run(
            argv,
            input=stdin_text,
            capture_output=True,
            text=True,
            # Never inherit the console codec. On a Japanese Windows box the
            # default is cp932, which raises on any byte git emits outside it --
            # and the exception left an empty log that read as "no commits".
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=cwd,
            env=env,
            check=False,
        )
        return Result(
            argv=argv,
            code=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            seconds=round(time.time() - started, 3),
        )
    except subprocess.TimeoutExpired as exc:
        return Result(
            argv=argv,
            code=None,
            stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
            stderr=(exc.stderr or "") if isinstance(exc.stderr, str) else "",
            seconds=round(time.time() - started, 3),
            timed_out=True,
        )
    except FileNotFoundError:
        return Result(
            argv=argv,
            code=127,
            stdout="",
            stderr=f"not found: {argv[0]}",
            seconds=round(time.time() - started, 3),
        )
