"""The calculator is checked against vectors whose scores are published."""

import pytest

from kataha.core import cvss

# Published CVSS 3.1 base scores. If the arithmetic drifts, one of these moves.
KNOWN = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "high"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "high"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", 5.5, "medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0, "none"),
]

@pytest.mark.parametrize("vector,expected,band", KNOWN)
def test_known_vectors(vector, expected, band):
    result = cvss.score(vector)
    assert result.base == pytest.approx(expected)
    assert result.severity == band

def test_zero_impact_scores_zero_regardless_of_exploitability():
    # A vector with no confidentiality, integrity or availability impact is
    # zero, not a small number: the specification says impact gates the total.
    assert cvss.score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").base == 0.0

def test_scope_change_raises_the_score():
    unchanged = cvss.score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N").base
    changed = cvss.score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N").base
    assert changed > unchanged

def test_missing_metric_is_refused_not_defaulted():
    # Defaulting a missing metric is how a vector becomes a wish.
    with pytest.raises(cvss.VectorError, match="missing metrics"):
        cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")

def test_unknown_metric_is_refused():
    with pytest.raises(cvss.VectorError, match="unknown metric"):
        cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/X:1")

def test_bad_value_is_refused():
    with pytest.raises(cvss.VectorError):
        cvss.score("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

def test_privileges_required_uses_the_changed_table_when_scope_changes():
    # PR:L is 0.62 unchanged and 0.68 changed; the wrong table is a silent
    # two-tenths error that no other check would catch.
    unchanged = cvss.score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
    changed = cvss.score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
    assert changed.exploitability > unchanged.exploitability

def test_build_produces_a_parseable_vector():
    vector = cvss.build(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H")
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.score(vector).base == 9.8
