"""Sandbox adapter tests that do not need a server."""

from __future__ import annotations

import pytest

from kataha.adapters.sandbox import REGISTRY, build
from kataha.adapters.sandbox.ssh_vm import SshVmSandbox, shell_quote
from kataha.core.errors import ConfigError


def test_registry_lists_both_sandboxes():
    assert set(REGISTRY) == {"local", "ssh-vm"}


def test_unknown_sandbox_raises():
    with pytest.raises(KeyError):
        build("docker")


def test_ssh_requires_a_credential():
    with pytest.raises(ConfigError) as exc:
        SshVmSandbox(host="h", user="u")
    assert "password or a key" in str(exc.value)


def test_ssh_requires_host_and_user():
    with pytest.raises(ConfigError):
        SshVmSandbox(host="", user="u", password="p")
    with pytest.raises(ConfigError):
        SshVmSandbox(host="h", user="", password="p")


def test_unreachable_host_reports_unavailable_not_clean():
    """A VM that is down must not look like a target that was clean."""
    sb = SshVmSandbox(host="192.0.2.1", user="nobody", password="x", connect_timeout=0.5)
    assert sb.available() is False


def test_shell_quote_escapes_semicolons():
    quoted = shell_quote("example.com; rm -rf /")
    assert ";" not in quoted or quoted.startswith("'")
    assert quoted != "example.com; rm -rf /"