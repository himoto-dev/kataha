"""A substring match is not a match."""

from kataha.core.productmatch import matches_programme

def test_post_does_not_match_postgres():
    assert not matches_programme('[{"product": "org.postgresql:postgresql"}]', "post")

def test_post_does_not_match_apostrophecms():
    assert not matches_programme('[{"product": "ApostropheCMS"}]', "post")

def test_pine_does_not_match_alpine():
    assert not matches_programme('[{"product": "Alpine"}]', "pine")

def test_blockchain_does_not_match_nimiq():
    assert not matches_programme('[{"product": "nimiq-blockchain"}]', "blockchain")

def test_tencent_matches_the_weknora_path():
    assert matches_programme('[{"product": "github.com/Tencent/WeKnora"}]', "tencent")

def test_short_names_are_refused_outright():
    assert not matches_programme("post everywhere", "post")

def test_infomaniak_matches_its_package():
    assert matches_programme('[{"product": "com.infomaniak.drive"}]', "infomaniak")
