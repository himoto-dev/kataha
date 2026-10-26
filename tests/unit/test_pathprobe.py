"""A route is a path that answers differently, once, from something other than an edge.

api.superdrug.com answered 403 on /api/v1 during a burst of requests and 404 on the
same path a minute later. The 403 was the edge reacting; the 404 was the truth. A
probe that records the first differing response as a finding reports the edge's mood
as the site's structure.
"""

from __future__ import annotations

from kataha.services.pathprobe import ProbeResult, Route, probe, summarise


class _FakeFetch:
    """Serves a scripted sequence of (status, body, headers) per path."""

    def __init__(self, script):
        self.script = script
        self.calls = []

    def __call__(self, host, path, limit=12000, timeout=20.0):
        self.calls.append(path)
        return self.script.get(path, (404, "Not found", {"Content-Type": "text/html"}))


NOT_FOUND = (404, "Not found", {"Content-Type": "text/html"})


def _run(monkeypatch, script, paths):
    fake = _FakeFetch(script)
    monkeypatch.setattr("kataha.services.pathprobe._fetch", fake)
    return probe("h.example", paths, delay=0), fake


def test_a_path_matching_the_catch_all_does_not_exist(monkeypatch):
    result, _ = _run(monkeypatch, {}, ["/a"])
    assert result.found == []


def test_a_path_that_differs_exists(monkeypatch):
    script = {"/real": (200, "<html><body>Dashboard</body></html>", {"Content-Type": "text/html"})}
    result, _ = _run(monkeypatch, script, ["/real"])
    assert [r.path for r in result.found] == ["/real"]


def test_an_edge_refusal_is_not_a_route(monkeypatch):
    script = {"/api/v1": (403, "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD></HTML>",
                          {"Content-Type": "text/html", "cf-ray": "8a1b"})}
    result, _ = _run(monkeypatch, script, ["/api/v1"])
    assert result.found == []
    assert "edge" in result.routes[0].reason


def test_a_plain_refusal_without_edge_markers_still_means_a_route(monkeypatch):
    script = {"/admin": (403, "<html>Forbidden: administrators only</html>",
                         {"Content-Type": "text/html"})}
    result, _ = _run(monkeypatch, script, ["/admin"])
    assert [r.path for r in result.found] == ["/admin"]


def test_the_baseline_and_the_shell_are_requested_before_the_paths(monkeypatch):
    """Two setup requests, then one per path.

    The baseline answers "what does this site say to everything"; the shell answers
    "what does a client route look like". Both are needed, and both are paid once.
    """
    result, fake = _run(monkeypatch, {}, ["/a", "/b"])
    assert fake.calls[0].startswith("/kataha-nonexistent")
    assert fake.calls[1] == "/"
    assert fake.calls[2:] == ["/a", "/b"]


def test_a_failed_baseline_stops_the_probe(monkeypatch):
    monkeypatch.setattr(
        "kataha.services.pathprobe._fetch",
        lambda *a, **k: (None, "ConnectionError", {}),
    )
    result = probe("h.example", ["/a"], delay=0)
    assert result.error
    assert result.routes == []


def test_the_summary_counts_hosts_and_paths():
    one = ProbeResult(host="h")
    one.routes.append(Route("/a", 200, True, "differs"))
    data = summarise([one])
    assert data["hosts"] == 1
    assert data["paths"] == 1
    assert data["found"] == 1
