"""Same-origin script discovery: follow what the page declares, nothing else."""

from __future__ import annotations

from kataha.services.jsassets import same_origin, script_urls


def test_relative_and_absolute_same_origin_scripts_are_collected():
    html = (
        '<script src="/vite/app.js"></script>'
        '<script src="https://docs.example.com/vite/x.js"></script>'
    )
    got = script_urls("https://docs.example.com/page", html)
    assert got == ["https://docs.example.com/vite/app.js", "https://docs.example.com/vite/x.js"]


def test_third_party_scripts_are_not_followed():
    html = '<script src="https://cdn.other.example/lib.js"></script>'
    assert script_urls("https://docs.example.com/", html) == []


def test_scheme_change_is_treated_as_another_origin():
    html = '<script src="http://docs.example.com/a.js"></script>'
    assert script_urls("https://docs.example.com/", html) == []


def test_analytics_is_skipped_even_when_proxied():
    html = '<script src="/gtag/js"></script>'
    assert script_urls("https://docs.example.com/", html) == []


def test_data_and_blob_urls_are_ignored():
    html = '<script src="data:text/javascript,1"></script>'
    assert script_urls("https://docs.example.com/", html) == []


def test_limit_is_respected_and_order_is_page_order():
    html = "".join(f'<script src="/a{i}.js"></script>' for i in range(6))
    got = script_urls("https://docs.example.com/", html, limit=3)
    assert got == [
        "https://docs.example.com/a0.js",
        "https://docs.example.com/a1.js",
        "https://docs.example.com/a2.js",
    ]


def test_module_prefetch_is_collected():
    html = '<script>import("/vite/lazy.mjs")</script>'
    assert script_urls("https://docs.example.com/", html) == [
        "https://docs.example.com/vite/lazy.mjs"
    ]


def test_duplicates_are_collapsed():
    html = '<script src="/a.js"></script><script src="/a.js"></script>'
    assert len(script_urls("https://docs.example.com/", html)) == 1


def test_same_origin_helper_is_case_sensitive_on_host_by_design():
    assert same_origin("https://a.example.com/", "https://a.example.com/x.js")
    assert not same_origin("https://a.example.com/", "https://A.example.com/x.js")
