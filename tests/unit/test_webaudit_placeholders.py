"""A matched shape is not a matched secret."""

from kataha.services.webaudit import looks_like_placeholder


def test_an_all_x_github_token_is_a_placeholder():
    assert looks_like_placeholder("github_token: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")


def test_a_figma_token_of_xs_is_a_placeholder():
    assert looks_like_placeholder("FIGMA_API_TOKEN: figd_" + "x" * 40)


def test_your_underscore_is_a_placeholder():
    assert looks_like_placeholder("api_key: your_api_key_here")


def test_an_example_word_is_a_placeholder():
    assert looks_like_placeholder("secret: example-value-not-real")


def test_a_real_looking_key_is_not_a_placeholder():
    # Real keys have no filler word and no run of six identical characters.
    assert not looks_like_placeholder("google_api_key: AIzaSyDMnOJKJFJr0D8QgU9XJfMxOPtZPNKW_is")
