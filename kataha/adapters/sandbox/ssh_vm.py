"""SSH sandbox: run builds and probes on a disposable VM.

Why a separate machine matters: building a target and running it against an
exploit should not happen on the analyst's box. A VM can be thrown away, and a
crash there costs nothing.

Two behaviours are deliberate:

* **No daemonising.** Starting a service with setsid or nohup under an SSH exec
  channel detaches it from the session, and the session then exits before the
  service is up, so the next command races the service. `start_background` holds
  the channel open instead and returns a handle the caller must keep.
* **Reachability is checked, not assumed.** `available()` opens a real connection.
  An adapter that reports "up" from configuration alone turns "VM was down" into
  "target was clean".
"""

from __future__ import annotations

import shlex
import time
from typing import Any

from kataha.core.errors import AdapterError, ConfigError
from kataha.ports.sandbox import ExecResult


class SshVmSandbox:
    """Sandbox backed by an SSH-reachable machine."""

    name = "ssh-vm"

    def __init__(
        self,
        host: str,
        user: str,
        password: str | None = None,
        key_path: str | None = None,
        port: int = 22,
        connect_timeout: float = 10.0,
    ) -> None:
        if not host or not user:
            raise ConfigError("ssh sandbox needs host and user")
        if not password and not key_path:
            raise ConfigError("ssh sandbox needs a password or a key")
        self.host = host
        self.user = user
        self.password = password
        self.key_path = key_path
        self.port = port
        self.connect_timeout = connect_timeout
        self._client: Any = None

    # -- transport ---------------------------------------------------------

    def _connect(self) -> Any:
        try:
            import paramiko
        except ModuleNotFoundError as exc:  # pragma: no cover - optional dep
            raise AdapterError("paramiko is required for the ssh sandbox") from exc
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                self.host,
                port=self.port,
                username=self.user,
                password=self.password,
                key_filename=self.key_path,
                timeout=self.connect_timeout,
                allow_agent=False,
                look_for_keys=False,
            )
        except Exception as exc:  # noqa: BLE001 - paramiko raises many types
            raise AdapterError(f"ssh connect to {self.host} failed: {exc}") from exc
        return client

    def _ensure(self) -> Any:
        if self._client is None:
            self._client = self._connect()
        return self._client

    def available(self) -> bool:
        try:
            self._ensure()
            return True
        except AdapterError:
            self._client = None
            return False

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None

    # -- execution ---------------------------------------------------------

    def run(self, command: str, timeout: float = 120.0) -> ExecResult:
        started = time.time()
        client = self._ensure()
        try:
            _, stdout, stderr = client.exec_command(command, timeout=timeout)
            out = stdout.read().decode("utf-8", "replace")
            err = stderr.read().decode("utf-8", "replace")
            code = stdout.channel.recv_exit_status()
            return ExecResult(
                code=code,
                stdout=out,
                stderr=err,
                seconds=round(time.time() - started, 3),
            )
        except Exception as exc:  # noqa: BLE001
            return ExecResult(
                code=None,
                stdout="",
                stderr=f"ssh exec failed: {exc}",
                seconds=round(time.time() - started, 3),
                timed_out="timeout" in str(exc).lower(),
            )

    def put(self, local_path: str, remote_path: str) -> None:
        client = self._ensure()
        try:
            sftp = client.open_sftp()
        except Exception as exc:  # noqa: BLE001
            raise AdapterError(f"sftp unavailable on {self.host}: {exc}") from exc
        try:
            sftp.put(local_path, remote_path)
        finally:
            sftp.close()

    def start_background(self, command: str, wait: float = 1.0) -> Any:
        """Start a long-running process and keep its channel open.

        Returns the channel so the caller owns its lifetime. Dropping the channel
        is how a service silently dies between two measurements.
        """
        client = self._ensure()
        stdin, stdout, stderr = client.exec_command(command, get_pty=True)
        if wait:
            time.sleep(wait)
        return stdout.channel

    def stop_background(self, channel: Any) -> None:
        try:
            channel.close()
        except Exception:  # noqa: BLE001 - closing a dead channel is fine
            pass


def from_config(cfg: dict) -> SshVmSandbox:
    """Build from a config mapping, so callers do not hard-code key names."""
    return SshVmSandbox(
        host=str(cfg.get("host", "")),
        user=str(cfg.get("user", "")),
        password=cfg.get("password"),
        key_path=cfg.get("key_path"),
        port=int(cfg.get("port", 22)),
    )


def shell_quote(value: str) -> str:
    """Quote for the remote shell.

    Remote commands go through a shell, unlike local ones, so anything
    target-derived has to be quoted before it is interpolated.
    """
    return shlex.quote(value)
