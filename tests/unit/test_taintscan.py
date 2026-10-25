"""Input-flow checks: sources, sinks, and the sanitisers between them."""

from __future__ import annotations

from kataha.services.taintscan import scan, scan_file


def _file(tmp_path, name, body):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")
    return p


def test_superglobal_into_sql_without_a_sanitiser_is_flagged(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\n$id = $_GET['id'];\n$wpdb->query( $sql );\n")
    out = scan_file(p, "a.php")
    assert [c.sink for c in out] == ["sql"]
    assert out[0].line == 2


def test_a_sanitiser_on_the_same_line_is_respected(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\n$id = absint( $_GET['id'] );\n$wpdb->query($sql);\n")
    assert scan_file(p, "a.php") == []


def test_a_sanitiser_on_an_adjacent_line_is_respected(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\n$id = $_GET['id'];\n$id = absint( $id );\n$wpdb->query($sql);\n")
    assert scan_file(p, "a.php") == []


def test_output_sink_is_flagged(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\necho $_GET['q'];\n")
    out = scan_file(p, "a.php")
    assert [c.sink for c in out] == ["output"]


def test_escaped_output_is_respected(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\necho esc_html( $_GET['q'] );\n")
    assert scan_file(p, "a.php") == []


def test_command_execution_sink_is_flagged(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\nsystem( $_REQUEST['cmd'] );\n")
    out = scan_file(p, "a.php")
    assert [c.sink for c in out] == ["exec"]


def test_unserialize_sink_is_flagged(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\n$x = unserialize( $_COOKIE['s'] );\n")
    out = scan_file(p, "a.php")
    assert [c.sink for c in out] == ["unserialize"]


def test_a_superglobal_with_no_sink_is_quiet(tmp_path):
    """Most request reads are harmless; only the ones reaching a sink matter."""
    p = _file(tmp_path, "a.php", "<?php\n$page = $_GET['page'];\n$flag = true;\n")
    assert scan_file(p, "a.php") == []


def test_comments_are_ignored(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\n// echo $_GET['q'];\n")
    assert scan_file(p, "a.php") == []


def test_sql_string_concatenation_is_flagged(tmp_path):
    p = _file(tmp_path, "a.php", "<?php\n$s = $_GET['a'];\n$wpdb->query( \"SELECT * FROM t WHERE x = $s\" );\n")
    out = scan_file(p, "a.php")
    assert out and out[0].sink in ("sql", "sql_concat")


def test_scan_counts_by_sink_and_skips_vendor(tmp_path):
    _file(tmp_path, "a.php", "<?php\necho $_GET['q'];\n")
    _file(tmp_path, "vendor/b.php", "<?php\necho $_GET['q'];\n")
    out, stats = scan(tmp_path)
    assert stats.files_scanned == 1
    assert stats.candidates == len(out) == 1
    assert stats.by_sink.get("output") == 1


def test_missing_root_is_not_an_error(tmp_path):
    out, stats = scan(tmp_path / "nope")
    assert out == [] and stats.files_scanned == 0