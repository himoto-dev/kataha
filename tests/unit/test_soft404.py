"""A 200 from a catch-all is not a path that exists.

appt-uat.healthclinics.superdrug.com returned 200 with the same 4165-byte shell for
/.env, /api/health, /_next/static/, /login and /api/. Judging by status alone would
have produced five findings out of one HTML file.

The fix is to compare against the site's own answer to a path that cannot exist.
"""

from __future__ import annotations

import pytest

from kataha.services.soft404 import baseline_path, fingerprint, judge, normalise, similarity

SHELL = (
    "<!doctype html><html><head><title>App</title></head>"
    "<body><div id=root></div><script src=/a.js></script></body></html>"
)
ABOUT = (
    "<!doctype html><html><head><title>About us</title></head><body>"
    + ("We are a pharmacy. " * 40)
    + "</body></html>"
)


def test_a_path_answering_with_the_shell_does_not_exist():
    v = judge("/.env", 200, SHELL, SHELL)
    assert v.exists is False
    assert "catch-all" in v.reason


def test_a_path_with_its_own_body_exists():
    v = judge("/about", 200, ABOUT, SHELL)
    assert v.exists is True


def test_a_refusal_proves_the_path_is_handled():
    """403 is not existence of content, but it is evidence of a route."""
    v = judge("/admin", 403, "Forbidden", SHELL)
    assert v.exists is True


def test_an_explicit_404_does_not_exist():
    assert judge("/nope", 404, "", SHELL).exists is False


def test_no_response_is_not_existence():
    assert judge("/x", None, "", SHELL).exists is False


def test_the_same_body_under_a_different_length_is_still_the_shell():
    v = judge("/x", 200, SHELL + " ", SHELL)
    assert v.exists is False


def test_a_near_copy_of_the_shell_is_caught_by_similarity():
    noisy = SHELL.replace("</body>", "<div>promo</div></body>")
    v = judge("/promo", 200, noisy, SHELL, threshold=0.8)
    assert v.exists is False
    assert v.similarity >= 0.8


def test_fingerprints_ignore_volatile_tokens():
    a = '<input name="csrf" value="abc123"> body'
    b = '<input name="csrf" value="zzz999"> body'
    assert fingerprint(a) == fingerprint(b)


def test_normalisation_collapses_whitespace():
    assert normalise("a  \n b") == "a b"


def test_similarity_is_zero_when_nothing_is_shared():
    assert similarity("aaaa", "zzzz") == 0.0


def test_the_baseline_path_is_unlikely_to_exist():
    path = baseline_path()
    assert path.startswith("/")
    assert "kataha" in path
    assert len(path) > 20


DENY = (
    "<!doctype html><html><head><title>Forbidden</title></head><body>"
    + ("Access denied by policy. " * 30)
    + "</body></html>"
)


def test_when_the_site_refuses_everything_a_403_is_not_evidence_of_a_route():
    """ccs.superdrug.com answers 403 with one page for every unknown path."""
    for path in ("/hac/", "/backoffice/", "/admin"):
        v = judge(path, 403, DENY, DENY)
        assert v.exists is False, path
        assert "catch-all" in v.reason


def test_a_403_with_a_different_body_still_means_a_handled_route():
    other = "<html><body>Forbidden: HAC requires an administrator session</body></html>"
    v = judge("/hac/", 403, other, DENY)
    assert v.exists is True


def test_the_baseline_outranks_a_successful_status():
    """A 200 that reproduces the catch-all is the catch-all."""
    v = judge("/x", 200, DENY, DENY)
    assert v.exists is False


def test_a_200_that_differs_from_the_baseline_is_real():
    v = judge("/real", 200, ABOUT, DENY)
    assert v.exists is True


SHELL = (
    "<!doctype html><html><head><title>Home</title></head>"
    "<body><div id=root></div><script src=/x.js></script></body></html>"
)
NOT_FOUND = "<html><body>404 Not Found</body></html>"


def test_a_200_that_reproduces_the_shell_is_a_client_route():
    """www.superdrugmobile.com: /, /register/ and /activate are one 661-byte shell.

    Against a 404 baseline all three read as findings. The shell is the baseline
    that settles it.
    """
    verdict = judge("/activate", 200, SHELL, NOT_FOUND, shell_body=SHELL)
    assert verdict.exists is False
    assert "shell" in verdict.reason


def test_a_200_that_differs_from_the_shell_is_still_a_route():
    verdict = judge("/api/data", 200, '{"a":1}', NOT_FOUND, shell_body=SHELL)
    assert verdict.exists is True


def test_without_a_shell_the_verdict_is_unchanged():
    assert judge("/activate", 200, SHELL, NOT_FOUND).exists is True


def test_an_empty_200_is_not_mistaken_for_the_shell():
    verdict = judge("/api/empty", 200, "", NOT_FOUND, shell_body=SHELL)
    assert verdict.exists is True
    assert "no body" in verdict.reason


NGINX_404 = (
    "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found"
    "</h1></center><hr><center>nginx/1.30.5</center></body></html>"
)
SPRING_404 = (
    chr(123) + chr(34) + "timestamp" + chr(34) + ":" + chr(34) + "x" + chr(34)
    + "," + chr(34) + "path" + chr(34) + ":" + chr(34) + "/sales-portal-api/"
    + chr(34) + "," + chr(34) + "status" + chr(34) + ":404,"
    + chr(34) + "requestId" + chr(34) + ":" + chr(34) + "a2f" + chr(34) + chr(125)
)


def test_a_404_from_a_different_server_is_named_as_such():
    """nginx HTML and a Spring JSON body are both 404 and are not the same server."""
    verdict = judge("/sales-portal-api/", 404, SPRING_404, NGINX_404)
    assert verdict.exists is False
    assert "another server" in verdict.reason


def test_the_sites_own_404_stays_explicit():
    verdict = judge("/missing", 404, NGINX_404, NGINX_404)
    assert verdict.exists is False
    assert "catch-all" in verdict.reason


def test_an_empty_404_is_not_called_another_server():
    verdict = judge("/empty", 404, "", NGINX_404)
    assert verdict.exists is False
    assert "another server" not in verdict.reason
