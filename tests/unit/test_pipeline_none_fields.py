"""A finding with unset optional fields must not crash the gate."""

import pytest

from kataha.core.findings import Claim, Finding, Stage
from kataha.services import pipeline


def make(**overrides):
    base = dict(
        id="t-nulls",
        title="a finding with None where a string is expected",
        target="t",
        programme="t",
        platform="t",
        claims=[Claim(statement="s", held=True, evidence="e")],
        refuted_by="r",
        not_established=[],
        remediation=None,
        remediation_verified=None,
        remediation_skipped_reason=None,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        stage="measured",
        submitted_ref=None,
        rendered={},
    )
    base.update(overrides)
    return Finding(**base)


@pytest.mark.parametrize(
    "field",
    ["remediation_skipped_reason", "submitted_ref", "cvss_vector", "refuted_by"],
)
def test_none_string_fields_do_not_crash_the_gate(field):
    finding = make(**{field: None})
    for stage in Stage:
        pipeline.gate(finding, stage)


def test_none_rendered_values_do_not_crash_a_render_check():
    finding = make(rendered={name: None for name in
                             (f.name for f in pipeline.INTIGRITI.fields)})
    pipeline.gate(finding, Stage.RENDERED, pipeline.INTIGRITI)


def test_summarise_works_on_a_sparse_finding():
    finding = make(remediation_skipped_reason=None, submitted_ref=None)
    assert "measured" in pipeline.summarise(finding)
