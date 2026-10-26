"""The claim type keeps 'not measured' apart from 'false'."""

import pytest

from kataha.core.findings import Claim, Finding, Stage

def test_unmeasured_claim_is_not_false():
    c = Claim("a record can be read without auth")
    assert c.held is None
    assert c.measured is False

def test_measured_claim_requires_evidence():
    with pytest.raises(ValueError, match="measured without evidence"):
        Claim("the key is public", held=True)

def test_evidence_without_a_verdict_is_refused():
    # Evidence attached to an unmeasured claim is a claim someone stopped
    # halfway through and then wrote up anyway.
    with pytest.raises(ValueError, match="carries evidence but is not measured"):
        Claim("the key is public", held=None, evidence="saw it")

def test_a_refuted_claim_counts_as_measured():
    c = Claim("ProcessBuilder is reachable", held=False, evidence="no converter")
    assert c.measured is True

def test_stage_order_is_fixed():
    assert Stage.DISCOVERED.next is Stage.HYPOTHESISED
    assert Stage.SUBMITTED.next is None
    assert Stage.SUBMITTED.rank > Stage.DISCOVERED.rank

def test_roundtrip_through_json():
    f = Finding(
        id="x", title="t", target="t",
        claims=[Claim("a", held=True, evidence="e"), Claim("b")],
        refuted_by="r", not_established=["b"],
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    )
    again = Finding.from_dict(f.to_dict())
    assert again.claims[1].held is None
    assert again.not_established == ["b"]
    assert again.severity == "critical"

def test_severity_is_derived_not_stored():
    f = Finding(id="x", title="t", target="t")
    assert f.severity == "unscored"
    f.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    assert f.severity == "medium"
