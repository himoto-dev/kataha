"""Local sandbox: run commands on this machine.

Used for work that is safe to do locally -- checking out a repository, running a
greppable audit, building a small PoC against a loopback service. Anything that
touches a remote target belongs in the hunt service, not here.
"""

from __future__ import annotations

import shutil
import subprocess
import time

from kataha.ports.sandbox import ExecResult


class LocalSandbox:
    """Sandbox backed by the local shell."""

    name = "local"

    def __init__(self, workdir: str | None = None, shell: str | None = None) -> None:
        self.workdir = workdir
        self.shell = shell or ("pwsh" if shutil.which("pwsh") else "sh")

    def available(self) -> bool:
        return shutil.which(self.shell) is not None

    def run(self, command: str, timeout: float = 120.0) -> ExecResult:
        started = time.time()
        argv = [self.shell, "-NoProfile", "-Command", command] if self.shell == "pwsh" else [
            self.shell, "-c", command
        ]
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                cwd=self.workdir,
                check=False,
            )
            return ExecResult(
                code=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                seconds=round(time.time() - started, 3),
            )
        except subprocess.TimeoutExpired:
            return ExecResult(None, "", "", round(time.time() - started, 3), timed_out=True)

    def put(self, local_path: str, remote_path: str) -> None:
        shutil.copyfile(local_path, remote_path)
