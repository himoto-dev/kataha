"""An application that hands you to a login service is not an exposed application.

admin.stage.vismaonline.com answered 200. The request had been redirected to
connect.identity.stagaws.visma.com and the body was Visma's login page. Counting that
as "alive, answered" says the admin console is reachable when what is reachable is an
identity provider doing its job.
"""

from __future__ import annotations

import pytest

from kataha.services.survey import AssetSurvey, summarise


def _s(redirect: str) -> AssetSurvey:
    s = AssetSurvey(platform="p", program="q", identifier="a.example")
    s.resolves = True
    s.tcp_open = True
    s.status = 200
    s.response_class = "answer"
    s.redirect_kind = redirect
    return s


def test_a_handoff_to_an_identity_provider_is_recorded_as_such():
    assert _s("identity_provider").behind_identity_provider is True


@pytest.mark.parametrize("kind", ["same_host", "other_host", ""])
def test_anything_else_is_not_called_a_gate(kind):
    assert _s(kind).behind_identity_provider is False


def test_the_summary_counts_the_handoffs():
    surveys = [_s("identity_provider"), _s("same_host"), _s("identity_provider")]
    data = summarise(surveys)
    assert data["behind_identity_provider"] == 2
