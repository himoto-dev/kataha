"""Delegation must refuse wasted calls before it spends one."""

import pytest

from kataha.services import delegate


def test_the_roles_are_the_registered_models():
    # opus was added after a6api answered it; it cannot serve as a spawned
    # agent (see MODELS.md) but it is a valid chat role.
    assert set(delegate.ROLES) == {"default", "vision", "sol", "kimi", "opus"}


def test_an_unknown_role_is_rejected():
    with pytest.raises(ValueError):
        delegate.ask("gpt-9", "hello")


def test_an_empty_prompt_is_rejected():
    with pytest.raises(ValueError):
        delegate.ask("sol", "   ")
