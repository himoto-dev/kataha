"""Source audit: precision is the property under test.

The first null check produced 1,348 false positives on 400 WordPress files. A
check like that is worse than none, because someone has to read all of it. Every
test here therefore pairs a defect with a decoy that must stay quiet.
"""

from __future__ import annotations

from kataha.services.sourceaudit import audit


def _tree(tmp_path, files: dict[str, str]):
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return tmp_path


# -- boundary_missing -----------------------------------------------------


def test_boundary_flags_length_arithmetic_in_a_copy(tmp_path):
    _tree(tmp_path, {"a.c": "void f(char *d, char *s, int n) {\n  memcpy(d, s, n + len);\n}\n"})
    out, _ = audit(tmp_path)
    assert [c.pattern for c in out] == ["boundary_missing"]
    assert out[0].line == 2


def test_boundary_ignores_a_literal_length(tmp_path):
    _tree(tmp_path, {"a.c": "void f(char *d, char *s) {\n  memcpy(d, s, 4);\n}\n"})
    assert audit(tmp_path)[0] == []


def test_boundary_ignores_comments(tmp_path):
    _tree(tmp_path, {"a.c": "// memcpy(d, s, n + len);\n"})
    assert audit(tmp_path)[0] == []


# -- null_unchecked ------------------------------------------------------


def test_null_flags_lookup_then_deref_of_the_same_variable(tmp_path):
    _tree(tmp_path, {
        "a.php": "<?php\n$user = get_user_by( 'id', $id );\n$name = $user->display_name;\n"
    })
    out, _ = audit(tmp_path)
    assert [c.pattern for c in out] == ["null_unchecked"]
    assert "$user" in out[0].rationale


def test_null_ignores_an_attribute_named_like_a_verb(tmp_path):
    """$user->first_name is not a lookup. This decoy caused 1,348 false hits."""
    _tree(tmp_path, {
        "a.php": "<?php\n'first_name' => $current_user->first_name,\n'last_name' => $current_user->last_name,\n"
    })
    assert audit(tmp_path)[0] == []


def test_null_respects_a_guard_between_lookup_and_deref(tmp_path):
    _tree(tmp_path, {
        "a.php": (
            "<?php\n$user = get_user_by( 'id', $id );\n"
            "if ( ! $user ) {\n    return;\n}\n$name = $user->display_name;\n"
        )
    })
    assert audit(tmp_path)[0] == []


def test_null_respects_isset_guard(tmp_path):
    _tree(tmp_path, {
        "a.php": "<?php\n$r = get_option( 'x' );\nif ( isset( $r ) ) {\n$v = $r['k'] ;\n}\n"
    })
    assert audit(tmp_path)[0] == []


def test_null_ignores_a_different_variable(tmp_path):
    _tree(tmp_path, {
        "a.php": "<?php\n$user = get_user_by( 'id', $id );\n$other->field = 1;\n"
    })
    assert audit(tmp_path)[0] == []


def test_null_stops_at_a_closing_brace(tmp_path):
    _tree(tmp_path, {
        "a.php": "<?php\nfunction t(){\n$u = get_user_by( 'id', 1 );\n}\n$u->x = 1;\n"
    })
    assert audit(tmp_path)[0] == []


# -- authz_gap -----------------------------------------------------------


def test_authz_flags_state_change_without_a_capability_check(tmp_path):
    _tree(tmp_path, {
        "h.php": "<?php\nfunction h() {\n  update_option( 'x', $_POST['y'] );\n}\n"
    })
    out, _ = audit(tmp_path)
    assert [c.pattern for c in out] == ["authz_gap"]
    assert "capability" in out[0].rationale


def test_authz_is_quiet_when_the_file_checks_capability(tmp_path):
    _tree(tmp_path, {
        "h.php": (
            "<?php\nfunction h() {\n"
            "  if ( ! current_user_can( 'manage_options' ) ) { return; }\n"
            "  update_option( 'x', 1 );\n}\n"
        )
    })
    assert audit(tmp_path)[0] == []


# -- coverage ------------------------------------------------------------


def test_vendor_trees_are_skipped(tmp_path):
    _tree(tmp_path, {
        "vendor/x/a.c": "void f(){ memcpy(d,s,n+len); }\n",
        "src/b.c": "int main(void){return 0;}\n",
    })
    out, stats = audit(tmp_path)
    assert out == []
    assert stats.files_scanned == 1


def test_missing_root_is_not_an_error(tmp_path):
    out, stats = audit(tmp_path / "nope")
    assert out == [] and stats.files_scanned == 0