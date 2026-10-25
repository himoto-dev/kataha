"""Measure service tests: the guard rails, not the probes."""

from __future__ import annotations

import pytest

from kataha.core.errors import InvariantViolation
from kataha.ports.sandbox import ExecResult
from kataha.services import measure


class FakeSandbox:
    name = "fake"

    def __init__(self, outputs: dict[str, ExecResult], up: bool = True):
        self.outputs = outputs
        self.up = up
        self.commands: list[str] = []

    def available(self) -> bool:
        return self.up

    def run(self, command: str, timeout: float = 120.0) -> ExecResult:
        self.commands.append(command)
        return self.outputs.get(command, ExecResult(1, "", "unexpected", 0.0))

    def put(self, local_path: str, remote_path: str) -> None:
        return None


def ok(stdout="hit"):
    return ExecResult(0, stdout, "", 0.1)


def fail(stderr="clean"):
    return ExecResult(1, "", stderr, 0.1)


def test_measurement_records_command_and_output():
    sb = FakeSandbox({"probe": fail()})
    m = measure.run_measured(sb, "probe-1", "probe")
    assert m.command == "probe"
    assert m.result.code == 1
    ev = m.evidence()
    assert ev[0].kind == "measure"
    assert ev[0].command == "probe"
    assert "exit=1" in ev[0].note


def test_control_evidence_is_attached_when_provided():
    sb = FakeSandbox({"probe": fail(), "control": ok()})
    m = measure.run_measured(sb, "p", "probe", control_command="control")
    kinds = [e.kind for e in m.evidence()]
    assert kinds == ["measure", "control"]
    assert m.control_ok is True
    assert m.trustworthy is True


def test_missing_control_means_untrustworthy():
    sb = FakeSandbox({"probe": fail()})
    m = measure.run_measured(sb, "p", "probe")
    assert m.control_ok is False
    assert m.trustworthy is False
    with pytest.raises(InvariantViolation) as exc:
        measure.assert_no_false_negative(m)
    assert "positive control" in str(exc.value)


def test_failing_control_blocks_a_clean_report():
    """A harness that cannot produce a signal must not be read as clean."""
    sb = FakeSandbox({"probe": fail(), "control": fail()})
    m = measure.run_measured(sb, "p", "probe", control_command="control")
    assert m.control_ok is False
    with pytest.raises(InvariantViolation):
        measure.assert_no_false_negative(m)


def test_probe_that_never_ran_proves_nothing():
    sb = FakeSandbox({"probe": ExecResult(None, "", "", 5.0, timed_out=True)}, up=False)
    with pytest.raises(InvariantViolation) as exc:
        measure.run_measured(sb, "p", "probe")
    assert "not reachable" in str(exc.value)


def test_unreachable_sandbox_is_an_error_not_an_empty_result():
    sb = FakeSandbox({}, up=False)
    with pytest.raises(InvariantViolation):
        measure.run_measured(sb, "p", "probe")


def test_trustworthy_measurement_passes_the_guard():
    sb = FakeSandbox({"probe": ok(), "control": ok()})
    m = measure.run_measured(sb, "p", "probe", control_command="control")
    measure.assert_no_false_negative(m)