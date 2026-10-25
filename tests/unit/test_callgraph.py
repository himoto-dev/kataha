"""Call-graph siblings: the Mosquitto case, reproduced synthetically.

The fixture is a miniature of the real defect: two readers do the same work, the
fix adds a size check to only one of them, and the analysis must name the other.
"""

from __future__ import annotations

import subprocess

import pytest

from kataha.services.callgraph import analyse, build_index, calls_in, guard_calls_from_diff
from kataha.util.git import Repo


def _git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], capture_output=True, text=True,
        check=True, encoding="utf-8", errors="replace",
    ).stdout.strip()


BROKER_BEFORE = """
void tcp_read(void *sock) {
    packet_alloc();
    socket_recv(sock);
    packet_free();
}
void ws_read(void *sock) {
    packet_alloc();
    socket_recv(sock);
    packet_free();
}
"""

BROKER_AFTER = """
void tcp_read(void *sock) {
    packet_alloc();
    socket_recv(sock);
    check_packet_oversize(sock);
    packet_free();
}
void ws_read(void *sock) {
    packet_alloc();
    socket_recv(sock);
    packet_free();
}
"""


@pytest.fixture()
def broker(tmp_path):
    p = tmp_path / "broker"
    (p / "src").mkdir(parents=True)
    _git(p, "init", "-b", "main")
    _git(p, "config", "user.email", "t@t")
    _git(p, "config", "user.name", "t")
    (p / "src" / "readers.c").write_text(BROKER_BEFORE)
    _git(p, "add", ".")
    _git(p, "commit", "-m", "initial readers")
    return p


def test_calls_in_extracts_names_and_skips_keywords():
    got = calls_in("if (x) { packet_alloc(); return sizeof(y); }")
    assert "packet_alloc" in got
    assert "sizeof" not in got
    assert "return" not in got


def test_guard_calls_from_diff_reads_only_added_lines():
    diff = (
        "--- a/x.c\n+++ b/x.c\n"
        "   socket_recv(sock);\n"
        "+  check_packet_oversize(sock);\n"
    )
    assert guard_calls_from_diff(diff) == {"check_packet_oversize"}


def test_guard_calls_ignores_non_check_calls():
    diff = "+  packet_alloc();\n"
    assert guard_calls_from_diff(diff) == set()


def test_index_records_calls_per_function(broker):
    index, stats = build_index(broker)
    assert stats.functions_indexed == 2
    node = index["src/readers.c::tcp_read"]
    assert {"packet_alloc", "socket_recv", "packet_free"} <= node.calls


def test_analyse_names_the_unguarded_peer(broker):
    (broker / "src" / "readers.c").write_text(BROKER_AFTER)
    _git(broker, "add", ".")
    _git(broker, "commit", "-m", "Security: check packet size before use")
    sha = _git(broker, "rev-parse", "HEAD")
    cands, stats = analyse(Repo(str(broker)), shas=[sha])
    assert stats.guards_found >= 1
    assert cands, "the unguarded WebSocket reader must surface"
    hit = cands[0]
    assert hit.candidate_function == "ws_read"
    assert hit.guard == "check_packet_oversize"
    assert "same work" in hit.rationale or "never calls" in hit.rationale
    assert hit.shared_calls


def test_analyse_is_quiet_when_both_paths_are_guarded(broker):
    both = BROKER_AFTER.replace(
        "    socket_recv(sock);\n    packet_free();\n}\n",
        "    socket_recv(sock);\n    check_packet_oversize(sock);\n    packet_free();\n}\n",
    )
    (broker / "src" / "readers.c").write_text(both)
    _git(broker, "add", ".")
    _git(broker, "commit", "-m", "Security: check packet size on both transports")
    sha = _git(broker, "rev-parse", "HEAD")
    cands, _ = analyse(Repo(str(broker)), shas=[sha])
    assert cands == []


def test_analyse_reports_when_no_guard_shape_is_added(broker):
    (broker / "src" / "readers.c").write_text(
        BROKER_BEFORE.replace("packet_free();\n}", "packet_free();\n    packet_alloc();\n}")
    )
    _git(broker, "add", ".")
    _git(broker, "commit", "-m", "Security: tidy")
    sha = _git(broker, "rev-parse", "HEAD")
    cands, stats = analyse(Repo(str(broker)), shas=[sha])
    assert cands == []
    assert any("no check-shaped call" in n for n in stats.notes)