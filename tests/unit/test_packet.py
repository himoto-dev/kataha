"""A packet says where a finding goes and what is still missing."""

import json

from kataha.core.findings import Claim, Finding
from kataha.services import packet, pipeline

def make(**over) -> Finding:
    base = dict(
        id="f", title="A public file leaks a key", target="example.test",
        platform="intigriti", programme="prog",
        claims=[Claim("the file is public", held=True, evidence="GET 200")],
        refuted_by="the file would be behind auth",
        not_established=[],
        remediation_skipped_reason="no fix to verify",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        rendered={"title": "t", "type": "Misconfiguration", "cwe": "CWE-200",
                  "severity_vector": "v", "poc": "p", "impact": "i", "fix": "f"},
    )
    base.update(over)
    return Finding(**base)

def test_a_complete_finding_is_ready_to_file():
    p = packet.build(make())
    assert p.ready is True
    assert p.blocked_at is pipeline.Stage.SUBMITTED
    assert "intigriti.com" in p.url

def test_a_missing_vector_is_not_ready():
    p = packet.build(make(cvss_vector=""))
    assert p.ready is False
    assert p.blocked_at is pipeline.Stage.SCORED

def test_an_empty_required_field_is_not_ready():
    p = packet.build(make(rendered={"title": "t"}))
    assert p.ready is False
    assert any("empty" in reason for reason in p.reasons)

def test_the_packet_shows_the_destination_and_every_field():
    text = packet.render(packet.build(make()))
    assert "Intigriti" in text
    assert "https://app.intigriti.com/programs/prog/detail" in text
    for field in ("title", "type", "cwe", "severity_vector", "poc", "impact", "fix"):
        assert field in text

def test_the_packet_separates_established_from_not_established():
    f = make(claims=[Claim("a", held=True, evidence="e"),
                     Claim("b", held=None)],
             not_established=["b"])
    text = packet.render(packet.build(f))
    assert "What was established" in text
    assert "What was not established" in text
    assert "- b" in text

def test_a_refuted_claim_appears_as_refuted():
    f = make(claims=[Claim("a", held=True, evidence="e"),
                     Claim("b", held=False, evidence="blocked")])
    text = packet.render(packet.build(f))
    assert "What was refuted" in text
    assert "NOT: b" in text

def test_severity_is_none_but_the_packet_still_says_ready():
    # Ready and worth filing are different questions. The packet answers only
    # the first, and must not pretend the second.
    p = packet.build(make(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"))
    assert p.ready is True
    assert p.finding.severity == "none"
