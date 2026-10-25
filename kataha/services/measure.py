"""Measure a candidate on a sandbox.

The service exists to make one thing hard: claiming a result you did not observe.
Every measurement records the command, the output, and whether the harness proved
it could detect anything at all. A harness that reports nothing without a positive
control is treated as a broken harness, not a clean target.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from kataha.core.errors import InvariantViolation
from kataha.core.models import Evidence
from kataha.ports.sandbox import ExecResult, Sandbox


@dataclass
class Measurement:
    label: str
    command: str
    result: ExecResult
    positive_control: ExecResult | None = None
    note: str = ""

    @property
    def ran(self) -> bool:
        return self.result.code is not None or self.result.timed_out

    @property
    def control_ok(self) -> bool:
        """Whether the harness demonstrated it can produce a signal at all."""
        if self.positive_control is None:
            return False
        return self.positive_control.ok

    @property
    def trustworthy(self) -> bool:
        """A negative result only means something if the control passed."""
        return self.ran and self.control_ok

    def evidence(self) -> list[Evidence]:
        items = [
            Evidence(
                kind="measure",
                command=self.command,
                output=(self.result.stdout or "")[-4000:],
                note=f"{self.label}: exit={self.result.code} "
                     f"timeout={self.result.timed_out} {self.note}".strip(),
            )
        ]
        if self.positive_control is not None:
            items.append(
                Evidence(
                    kind="control",
                    command=self.command,
                    output=(self.positive_control.stdout or "")[-2000:],
                    note=f"positive control for {self.label}: "
                         f"exit={self.positive_control.code}",
                )
            )
        return items


def run_measured(
    sandbox: Sandbox,
    label: str,
    command: str,
    control_command: str | None = None,
    timeout: float = 120.0,
    note: str = "",
) -> Measurement:
    """Run a probe and, when given, the control that proves the probe works."""
    if not sandbox.available():
        raise InvariantViolation(f"sandbox {sandbox.name!r} is not reachable")
    result = sandbox.run(command, timeout=timeout)
    control = sandbox.run(control_command, timeout=timeout) if control_command else None
    return Measurement(
        label=label,
        command=command,
        result=result,
        positive_control=control,
        note=note,
    )


def assert_no_false_negative(measurement: Measurement) -> None:
    """Guard for the moment a clean result is about to be reported."""
    if not measurement.ran:
        raise InvariantViolation(
            f"{measurement.label}: the probe never ran, so it proves nothing"
        )
    if not measurement.control_ok:
        raise InvariantViolation(
            f"{measurement.label}: no passing positive control. A harness that "
            f"cannot produce a signal must not be reported as a clean target."
        )
