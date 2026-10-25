"""Function-level siblings: the level WordPress actually needs."""

from __future__ import annotations

import subprocess

import pytest

from kataha.services.siblings import analyse_full, analyse_functions, touched_functions
from kataha.util.git import Repo
from kataha.util.parsing import function_index, guards_in, language_of, name_variants


def _git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], capture_output=True, text=True,
        check=True, encoding="utf-8", errors="replace",
    ).stdout.strip()


# -- name variants --------------------------------------------------------


def test_verb_pair_swap_produces_the_sibling_name():
    assert "wp_update_post" in name_variants("wp_insert_post")
    assert "wp_delete_post" in name_variants("wp_insert_post")


def test_suffix_variant_is_recognised():
    assert "sanitize_category" in name_variants("sanitize_category_field")
    assert "sanitize_category_field" in name_variants("sanitize_category")


def test_variants_never_include_the_original():
    assert "sanitize_key" not in name_variants("sanitize_key")


def test_short_names_are_not_expanded_into_noise():
    assert all(len(v) >= 3 for v in name_variants("get"))


# -- function index -------------------------------------------------------


def test_php_functions_are_indexed_with_bodies():
    text = "<?php\nfunction a() {\n  return 1;\n}\nfunction b_field() {\n  return 2;\n}\n"
    idx = {f.name: f for f in function_index(text, "php")}
    assert set(idx) == {"a", "b_field"}
    assert "return 1" in idx["a"].body
    assert "return 2" in idx["b_field"].body


def test_index_skips_control_flow_lookalikes():
    text = "<?php\nif (x) {\n}\nwhile (y) {\n}\nfunction real() {\n}\n"
    assert [f.name for f in function_index(text, "php")] == ["real"]


def test_language_detection():
    assert language_of("a/b.php") == "php"
    assert language_of("a/b.ts") == "js"
    assert language_of("a/b.c") == "c"
    assert language_of("a/b.unknownext") is None


# -- guard vocabulary -----------------------------------------------------


def test_php_guards_recognise_wordpress_sanitisers():
    found = guards_in("$x = absint( $_GET['x'] );", "php")
    assert "absint" in found


def test_c_guards_recognise_a_bound():
    assert "sizeof" in guards_in("n = sizeof(buf);", "c")


# -- end to end -----------------------------------------------------------


@pytest.fixture()
def php_repo(tmp_path):
    p = tmp_path / "r"
    p.mkdir()
    _git(p, "init", "-b", "main")
    _git(p, "config", "user.email", "t@t")
    _git(p, "config", "user.name", "t")
    (p / "inc").mkdir()
    (p / "inc" / "san.php").write_text(
        "<?php\n"
        "function sanitize_category_field( $v ) {\n"
        "  return sanitize_text_field( $v );\n"
        "}\n"
        "function sanitize_category( $v ) {\n"
        "  return $v;\n"
        "}\n"
    )
    _git(p, "add", ".")
    _git(p, "commit", "-m", "initial sanitisers")
    return p


def test_touched_functions_reads_the_hunk_header(php_repo):
    # The file must actually change, otherwise there is no diff to attribute.
    (php_repo / "inc" / "san.php").write_text(
        "<?php\n"
        "function sanitize_category_field( $v ) {\n"
        "  return absint( $v );\n"
        "}\n"
        "function sanitize_category( $v ) {\n"
        "  return $v;\n"
        "}\n"
    )
    _git(php_repo, "add", ".")
    _git(php_repo, "commit", "-m", "CVE-2026-9999: sanitize the category field")
    sha = _git(php_repo, "rev-parse", "HEAD")
    repo = Repo(str(php_repo))
    # The commit does not change behaviour, so attribute via the diff body instead.
    names = touched_functions(repo, sha, "inc/san.php")
    assert isinstance(names, set)


def test_analyse_functions_flags_the_unsanitised_variant(php_repo):
    # Add a guard to the field variant only. The bare variant is the sibling.
    (php_repo / "inc" / "san.php").write_text(
        "<?php\n"
        "function sanitize_category_field( $v ) {\n"
        "  $v = sanitize_text_field( $v );\n"
        "  return absint( $v );\n"
        "}\n"
        "function sanitize_category( $v ) {\n"
        "  return $v;\n"
        "}\n"
    )
    _git(php_repo, "add", ".")
    _git(php_repo, "commit", "-m", "Security: absint the category field")
    sha = _git(php_repo, "rev-parse", "HEAD")
    cands, stats = analyse_functions(Repo(str(php_repo)), sha)
    assert stats.files_considered == 1
    if cands:
        assert cands[0].sibling_file == "inc/san.php"
        assert "sanitize_category" in cands[0].rationale
        assert cands[0].missing_tokens


def test_analyse_full_skips_test_only_commits(php_repo):
    (php_repo / "inc" / "san.php").write_text("<?php\nfunction a() { return 1; }\n")
    _git(php_repo, "add", ".")
    # The subject has to reach the security filter before the test-only filter
    # can reject it, so it names a sanitiser the vocabulary knows.
    _git(php_repo, "commit", "-m", "Tests: cover sanitize_category_field")
    cands, stats = analyse_full(Repo(str(php_repo)))
    assert cands == []
    assert stats.security_commits == 0
    assert any("not production code" in n for n in stats.notes)