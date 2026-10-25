"""Sandbox port: where code gets built, run, and measured.

The engine must never assume a target can be built on the machine doing the
analysis. A sandbox is anything that can run a command somewhere and return its
output, so the same hunt service works against a local shell or a throwaway VM.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass
class ExecResult:
    code: int | None
    stdout: str
    stderr: str
    seconds: float
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.code == 0


class Sandbox(Protocol):
    name: str

    def available(self) -> bool:
        """Whether the sandbox can be reached right now."""
        ...

    def run(self, command: str, timeout: float = 120.0) -> ExecResult:
        """Run a shell command inside the sandbox."""
        ...

    def put(self, local_path: str, remote_path: str) -> None:
        """Copy a file in, so probes can be staged."""
        ...
