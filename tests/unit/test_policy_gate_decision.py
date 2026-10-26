"""The gate decides which discovered hosts may be touched at all.

Certificate transparency turned up 145 hosts under the VFS Global scope and 11 under
EZVIZ. Both programmes forbid automated scanners, so none of those hosts may be
probed by this engine no matter how interesting the names look -- UAT environments
with auth in them are exactly what a scanner would want and exactly what the policy
puts out of reach.

superdrug's policy carries no such prohibition, so its 68 discovered hosts are
reachable. The distinction is the policy, not the asset.
"""

from __future__ import annotations

from kataha.services.policyparse import facts, prohibited_automation_reason

VFS = (
    "- Do not use automated scanners or tools that generate large amount of "
    "network traffic."
)
EZVIZ = (
    "You must avoid tests that could cause degradation or interruption of our "
    "service systems (refrain from using automated tools, and limit yourself about "
    "requests per second)."
)
SUPERDRUG = (
    "By participating in this program, you agree to: Respect the Community Code of "
    "Conduct. Respect the scope of the program."
)


def test_a_programme_forbidding_scanners_is_not_allowed():
    assert facts(VFS).allowed is False


def test_a_programme_asking_to_refrain_from_tools_is_not_allowed():
    assert facts(EZVIZ).allowed is False


def test_boilerplate_permission_is_not_a_prohibition():
    assert facts(SUPERDRUG).allowed is True


def test_silence_does_not_read_as_a_prohibition():
    assert facts("").allowed is True


def test_the_reason_is_recoverable_for_a_report():
    reason = prohibited_automation_reason(VFS)
    assert reason
