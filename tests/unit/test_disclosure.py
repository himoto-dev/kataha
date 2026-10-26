"""Look only where the site itself points, and believe only what differs.

The check that found the Visma configuration was a conventional-name lookup compared
against the host's own catch-all: two other hosts in the same programme answered 200
with their site page for /config.json and were correctly discarded. Without that
comparison the same round would have produced three "findings" and one fact.
"""

from __future__ import annotations

from kataha.services.disclosure import Hit, Disclosure, script_urls, summarise


def test_script_urls_come_from_the_page_itself():
    html = '<script src="/main-ABC.js"></script><script src="/chunk-X.js"></script>'
    assert script_urls(html) == ["/main-ABC.js", "/chunk-X.js"]


def test_script_urls_are_deduplicated_and_bounded():
    html = '<script src="/a.js"></script>' * 10
    assert script_urls(html, limit=3) == ["/a.js"]


def test_a_relative_script_url_is_normalised():
    assert script_urls('<script src="js/app.js"></script>') == ["/js/app.js"]


def test_no_scripts_means_no_source_maps_to_try():
    assert script_urls("<html><body>nothing</body></html>") == []


def test_a_hit_carries_its_severity_from_its_kind():
    hit = Hit(host="h", path="/config.json", kind="framework_config", status=200,
              bytes_read=13827, severity="low")
    assert hit.severity == "low"


def test_the_summary_counts_kinds_and_hosts():
    one = Disclosure(host="a", checked=5)
    one.hits.append(Hit(host="a", path="/robots.txt", kind="meta", status=200, bytes_read=20))
    two = Disclosure(host="b", checked=5)
    data = summarise([one, two])
    assert data["hosts"] == 2
    assert data["checked"] == 10
    assert data["hosts_with_hits"] == 1
    assert data["hits"] == 1
    assert data["kinds"] == {"meta": 1}
