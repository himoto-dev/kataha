"""Run commands on the lab VM.

YG provisioned an Ubuntu 24.04 VM at 192.168.182.151 as a place where anything may
be done. This module is the only way the rest of the project reaches it, so that the
target address and credentials live in one place.

    from kataha.lab import run, put, get

    run("uname -a")              -> (stdout, stderr, exit_status)
    put(b"data", "/tmp/x")       -> writes bytes
    get("/tmp/x")                -> bytes

Key-based auth with a 3072-bit RSA key at the repository root (gitignored), and
passwordless sudo for the lab account, so rounds never block on a prompt.
"""

from __future__ import annotations

import io
from pathlib import Path

HOST = "192.168.182.151"
USER = "dsh"
KEY = Path(__file__).resolve().parents[1] / "_lab_key"


def _client():
    import paramiko

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, key_filename=str(KEY), timeout=25,
              allow_agent=False, look_for_keys=False)
    return c


def run(cmd: str, timeout: int = 120):
    """Run a shell command as the lab user. Returns (stdout, stderr, status)."""
    c = _client()
    try:
        _, out, err = c.exec_command(cmd, timeout=timeout)
        o = out.read().decode("utf-8", "replace")
        e = err.read().decode("utf-8", "replace")
        return o, e, out.channel.recv_exit_status()
    finally:
        c.close()


def sudo(cmd: str, timeout: int = 120):
    """Run a shell command as root via passwordless sudo."""
    return run("sudo -n " + cmd, timeout=timeout)


def put(data: bytes, remote: str):
    c = _client()
    try:
        sftp = c.open_sftp()
        with sftp.file(remote, "wb") as f:
            f.write(data)
        sftp.close()
    finally:
        c.close()


def get(remote: str) -> bytes:
    c = _client()
    try:
        sftp = c.open_sftp()
        with sftp.file(remote, "rb") as f:
            return f.read()
    finally:
        c.close()
