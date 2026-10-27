"""Delegation must refuse wasted calls before it spends one."""

import pytest

from kataha.services import delegate


def test_the_four_roles_are_the_registered_models():
    assert set(delegate.ROLES) == {"default", "vision", "sol", "kimi"}


def test_an_unknown_role_is_rejected():
    with pytest.raises(ValueError):
        delegate.ask("gpt-9", "hello")


def test_an_empty_prompt_is_rejected():
    with pytest.raises(ValueError):
        delegate.ask("sol", "   ")
