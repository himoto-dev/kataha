"""Sandbox adapters."""

from kataha.adapters.sandbox.local import LocalSandbox
from kataha.adapters.sandbox.ssh_vm import SshVmSandbox

REGISTRY = {"local": LocalSandbox, "ssh-vm": SshVmSandbox}


def build(name: str, **kwargs) -> object:
    try:
        cls = REGISTRY[name]
    except KeyError:
        raise KeyError(
            f"unknown sandbox {name!r}; known: {', '.join(sorted(REGISTRY))}"
        ) from None
    return cls(**kwargs)


__all__ = ["REGISTRY", "build", "LocalSandbox", "SshVmSandbox"]
