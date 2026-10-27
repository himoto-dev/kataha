"""Every gate refuses for the reason it exists, and only that reason."""

import pytest

from kataha.core.findings import Claim, Finding, Stage
from kataha.services import pipeline

def make(**over) -> Finding:
    base = dict(
        id="f", title="t", target="t.example",
        claims=[
            Claim("the key is in the bundle", held=True, evidence="literal at offset"),
            Claim("a record is readable without auth", held=None),
        ],
        refuted_by="the bundle is behind auth",
        not_established=["a record is readable without auth"],
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    )
    base.update(over)
    return Finding(**base)

def test_no_claims_is_refused():
    reasons = pipeline.gate(Finding(id="f", title="t", target="t", refuted_by="r"),
                            Stage.HYPOTHESISED)
    assert any("no claims" in r for r in reasons)

def test_no_refutation_condition_is_refused():
    f = make(refuted_by="")
    reasons = pipeline.gate(f, Stage.HYPOTHESISED)
    assert any("refutation condition" in r for r in reasons)

def test_unmeasured_claim_must_be_declared():
    f = make(not_established=[])
    reasons = pipeline.gate(f, Stage.MEASURED)
    assert any("not declared in not_established" in r for r in reasons)

def test_declaring_it_clears_the_gate():
    assert pipeline.gate(make(), Stage.MEASURED) == []

def test_all_claims_refuted_is_not_measured():
    f = make(claims=[Claim("a", held=False, evidence="blocked")], not_established=[])
    reasons = pipeline.gate(f, Stage.MEASURED)
    assert any("no claim was measured true" in r for r in reasons)

def test_remediation_needs_a_verdict_or_a_reason():
    f = make()
    reasons = pipeline.gate(f, Stage.REMEDIATED)
    assert any("no remediation" in r for r in reasons)

def test_skipping_remediation_with_a_reason_passes():
    f = make(remediation_skipped_reason="design defect, not a code fix")
    assert pipeline.gate(f, Stage.REMEDIATED) == []

def test_bad_vector_is_refused():
    f = make(cvss_vector="CVSS:3.1/AV:N")
    reasons = pipeline.gate(f, Stage.SCORED)
    assert any("does not parse" in r for r in reasons)

def test_missing_vector_is_refused():
    f = make(cvss_vector="")
    assert any("no cvss vector" in r for r in pipeline.gate(f, Stage.SCORED))

def test_rendered_needs_a_target():
    reasons = pipeline.gate(make(), Stage.RENDERED, target=None)
    assert any("no submission target" in r for r in reasons)

def test_empty_required_field_is_refused():
    f = make(rendered={"title": "t"})
    reasons = pipeline.render_reasons(f, pipeline.INTIGRITI)
    assert any("'poc' is empty" in r for r in reasons)

def test_over_limit_field_is_refused():
    f = make(rendered={
        "title": "t", "type": "x", "cwe": "c", "severity_vector": "v",
        "poc": "a" * 30001, "impact": "i", "fix": "f",
    })
    reasons = pipeline.render_reasons(f, pipeline.INTIGRITI)
    assert any("limit is 30000" in r for r in reasons)

def test_field_not_on_the_form_is_refused():
    f = make(rendered={"nonsense": "x"})
    reasons = pipeline.render_reasons(f, pipeline.INTIGRITI)
    assert any("not on this form" in r for r in reasons)

def test_submitted_needs_a_reference():
    f = make()
    reasons = pipeline.gate(f, Stage.SUBMITTED)
    assert any("no submission reference" in r for r in reasons)

def test_advance_stops_at_the_first_refusal():
    f = make(not_established=[])
    result = pipeline.advance(f, pipeline.INTIGRITI)
    assert result.reached is Stage.HYPOTHESISED
    assert result.blocked_at is Stage.MEASURED

def test_advance_never_skips_a_stage():
    f = make()
    f.rendered = {
        "title": "t", "type": "x", "cwe": "c", "severity_vector": f.cvss_vector,
        "poc": "p", "impact": "i", "fix": "f",
    }
    f.remediation_skipped_reason = "design defect"
    result = pipeline.advance(f, pipeline.INTIGRITI)
    # It may reach RENDERED, but SUBMITTED is still refused.
    assert result.reached is Stage.RENDERED
    assert result.blocked_at is Stage.SUBMITTED

def test_the_two_filed_reports_carry_a_real_reference():
    # Both were filed on 2026-10-27 and carried an attestation rather than an
    # identifier. On 2026-10-28 the operator supplied the platform references, so
    # the invariant tightened: a filed report must carry a reference that locates
    # it. This test has now been rewritten twice for the same reason -- it pins the
    # current state of a filing, and that state improved.
    import json
    from pathlib import Path

    expected = {
        "xstream-record-converter": "GHSA-wxm6-j2fh-99q6",
        "marionnaud-bundle-key": "ASWATSON-CDOBIF8J",
    }
    for name, reference in expected.items():
        path = Path("kataha/knowledge/findings") / f"{name}.json"
        finding = Finding.from_dict(json.loads(path.read_text(encoding="utf-8")))
        target = (pipeline.GITHUB_ADVISORY if finding.platform == "github"
                  else pipeline.INTIGRITI)
        result = pipeline.advance(finding, target)
        assert result.reached is Stage.SUBMITTED
        # A reference that locates the report, not a promise that one exists.
        assert finding.submitted_ref == reference
        assert finding.submitted_url.startswith("https://")



def test_a_zero_score_still_passes_the_scored_gate():
    # A vector that scores 0.0 is a valid vector. The gate checks that the score
    # can be computed, not that it is high -- whether the finding is worth filing
    # is a different question, and not one the pipeline decides.
    f = make(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
             remediation_skipped_reason="no fix to verify; a console restriction is the owner's")
    assert pipeline.gate(f, Stage.SCORED) == []
    assert f.severity == "none"
