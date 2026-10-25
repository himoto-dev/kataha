"""Deep WordPress assessment for a single host.

Read-only throughout: no writes, no brute force, no exploitation. Every request
is recorded so the result can be reproduced.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Files that should never be downloadable.
SENSITIVE_FILES = (
    "/wp-config.php", "/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save",
    "/wp-config.php.orig", "/wp-config.txt", "/wp-config.php.swp", "/.wp-config.php.swp",
    "/wp-config.php.disabled", "/wp-config.bak", "/wp-config.old",
    "/.env", "/.env.bak", "/.env.local", "/.git/config", "/.git/HEAD",
    "/.svn/entries", "/.hg/hgrc", "/.DS_Store", "/debug.log", "/wp-content/debug.log",
    "/error_log", "/php_errorlog", "/.htaccess", "/.htpasswd",
    "/backup.sql", "/db.sql", "/dump.sql", "/database.sql", "/backup.zip",
    "/wp-content/backup.zip", "/wp-content/uploads/backup.zip",
    "/xmlrpc.php", "/wp-cron.php", "/wp-admin/install.php", "/wp-admin/setup-config.php",
    "/readme.html", "/license.txt", "/wp-includes/version.php",
    "/server-status", "/server-info", "/phpinfo.php", "/info.php", "/test.php",
)

# Directories that should not list.
LISTABLE_DIRS = (
    "/wp-content/uploads/", "/wp-content/plugins/", "/wp-content/themes/",
    "/wp-content/", "/wp-includes/", "/wp-admin/", "/",
)

# REST routes worth asking for.
REST_ROUTES = (
    "/wp-json/", "/wp-json/wp/v2/users", "/wp-json/wp/v2/users/1",
    "/wp-json/wp/v2/posts", "/wp-json/wp/v2/pages", "/wp-json/wp/v2/media",
    "/wp-json/wp/v2/comments", "/wp-json/wp/v2/categories", "/wp-json/wp/v2/tags",
    "/wp-json/wp/v2/settings", "/wp-json/wp/v2/plugins", "/wp-json/wp/v2/themes",
    "/wp-json/wp/v2/statuses", "/wp-json/wp/v2/types", "/wp-json/wp/v2/taxonomies",
    "/wp-json/oembed/1.0/embed?url=/", "/wp-json/", "/?rest_route=/",
    "/wp-json/batch/v1",
)

# Query parameters that alter what the API returns.
REST_PROBES = (
    "/wp-json/wp/v2/pages?status=any&per_page=100",
    "/wp-json/wp/v2/posts?status=any&per_page=100",
    "/wp-json/wp/v2/pages?context=edit",
    "/wp-json/wp/v2/users?context=edit",
    "/wp-json/wp/v2/media?per_page=100",
    "/wp-json/wp/v2/comments?per_page=100",
    "/?rest_route=/wp/v2/users",
    "/wp-json/wp/v2/pages?per_page=100&_fields=id,title,status,content",
)


@dataclass
class Finding:
    kind: str
    severity: str
    url: str
    status: int
    detail: str
    evidence: str = ""

    def as_dict(self) -> dict:
        return {"kind": self.kind, "severity": self.severity, "url": self.url,
                "status": self.status, "detail": self.detail,
                "evidence": self.evidence[:600]}


@dataclass
class WPAssessment:
    host: str
    version: str = ""
    php_version: str = ""
    server: str = ""
    findings: list = field(default_factory=list)
    plugins: list = field(default_factory=list)
    themes: list = field(default_factory=list)
    rest_routes: list = field(default_factory=list)
    users_found: list = field(default_factory=list)
    requests: int = 0
    errors: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "host": self.host, "version": self.version, "php_version": self.php_version,
            "server": self.server, "requests": self.requests,
            "plugins": self.plugins, "themes": self.themes,
            "rest_routes": self.rest_routes, "users_found": self.users_found,
            "findings": [f.as_dict() for f in self.findings],
            "errors": self.errors,
        }


def _get(host: str, path: str, *, accept: str = "*/*", method: str = "GET",
         timeout: float = 20.0) -> tuple[int, dict, str]:
    url = "https://" + host + path
    req = urllib.request.Request(url, method=method)
    req.add_header("User-Agent", UA)
    req.add_header("Accept", accept)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(400_000).decode("utf-8", "replace")
            return r.status, {k.lower(): v for k, v in r.headers.items()}, body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(200_000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body
    except Exception as exc:  # noqa: BLE001
        return -1, {}, str(exc)[:120]


def assess(host: str, *, delay: float = 0.4) -> WPAssessment:
    a = WPAssessment(host=host)

    # 1. Baseline identity
    st, hd, body = _get(host, "/")
    a.requests += 1
    a.server = hd.get("server", "")
    a.php_version = hd.get("x-powered-by", "")
    m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', body)
    if m:
        a.version = m.group(1)
    else:
        st2, _, body2 = _get(host, "/wp-includes/css/wp-embed-template.min.css")
        a.requests += 1
        m2 = re.search(r"ver=([0-9.]+)", body2)
        if m2:
            a.version = m2.group(1) + " (from asset query string)"

    # 2. Sensitive file exposure
    for path in SENSITIVE_FILES:
        st, hd, body = _get(host, path)
        a.requests += 1
        if st != 200:
            time.sleep(delay)
            continue
        low = body.lower()
        # A 200 with a WordPress 404 page is not exposure.
        is_wp_404 = ("page not found" in low or "404" in low[:400]) and len(body) < 4000
        is_empty = len(body.strip()) == 0
        if is_empty:
            a.findings.append(Finding(
                "empty-200", "info", "https://" + host + path, st,
                "requested file returns HTTP 200 with an empty body", ""))
        elif is_wp_404:
            pass
        elif "wp-config" in path and ("DB_NAME" in body or "DB_PASSWORD" in body):
            a.findings.append(Finding(
                "config-disclosure", "critical", "https://" + host + path, st,
                "database configuration exposed", body[:400]))
        elif "Fatal error" in body or "Warning:" in body:
            a.findings.append(Finding(
                "php-error-disclosure", "medium", "https://" + host + path, st,
                "PHP error rendered to client, revealing the document root",
                body[:400]))
        elif "Index of /" in body:
            a.findings.append(Finding(
                "directory-listing", "medium", "https://" + host + path, st,
                "directory listing enabled", body[:300]))
        elif len(body) > 200:
            a.findings.append(Finding(
                "file-exposed", "low", "https://" + host + path, st,
                "file is downloadable", body[:300]))
        time.sleep(delay)

    # 3. Directory listing
    for path in LISTABLE_DIRS:
        st, hd, body = _get(host, path)
        a.requests += 1
        if st == 200 and "Index of /" in body:
            a.findings.append(Finding(
                "directory-listing", "medium", "https://" + host + path, st,
                "directory listing enabled", body[:300]))
        time.sleep(delay)

    # 4. Plugin and theme inventory from the landing page
    for m in re.finditer(r"/wp-content/plugins/([a-zA-Z0-9_\-]+)/", body):
        if m.group(1) not in a.plugins:
            a.plugins.append(m.group(1))
    for m in re.finditer(r"/wp-content/themes/([a-zA-Z0-9_\-]+)/", body):
        if m.group(1) not in a.themes:
            a.themes.append(m.group(1))

    for plugin in list(a.plugins)[:12]:
        st, _, txt = _get(host, "/wp-content/plugins/%s/readme.txt" % plugin, accept="text/plain")
        a.requests += 1
        if st == 200:
            ver = re.search(r"Stable tag:\s*([0-9A-Za-z.\-]+)", txt)
            tested = re.search(r"Tested up to:\s*([0-9.]+)", txt)
            a.findings.append(Finding(
                "plugin-version", "info",
                "https://" + host + "/wp-content/plugins/%s/readme.txt" % plugin, st,
                "plugin %s version %s (tested up to WP %s)" % (
                    plugin,
                    ver.group(1) if ver else "?",
                    tested.group(1) if tested else "?"),
                txt[:300]))
        time.sleep(delay)

    # 5. REST surface
    for path in REST_ROUTES:
        st, hd, body = _get(host, path, accept="application/json")
        a.requests += 1
        if st == 200 and "json" in hd.get("content-type", ""):
            a.rest_routes.append(path)
        time.sleep(delay)

    # 6. REST probes that could leak unpublished content or users
    for path in REST_PROBES:
        st, hd, body = _get(host, path, accept="application/json")
        a.requests += 1
        if st != 200 or "json" not in hd.get("content-type", ""):
            time.sleep(delay)
            continue
        try:
            doc = json.loads(body)
        except json.JSONDecodeError:
            time.sleep(delay)
            continue
        if isinstance(doc, list) and doc:
            items = [d for d in doc if isinstance(d, dict)]
            statuses = {str(d.get("status", "")) for d in items}
            if statuses - {"publish"}:
                a.findings.append(Finding(
                    "unpublished-content", "high", "https://" + host + path, st,
                    "REST returned non-published items: %s" % ",".join(sorted(statuses)),
                    body[:400]))
            for d in items:
                if "slug" in d and "users" in path:
                    a.users_found.append(str(d.get("slug")))
            if len(items) > 0 and "context=edit" in path:
                a.findings.append(Finding(
                    "rest-edit-context", "high", "https://" + host + path, st,
                    "REST accepted context=edit unauthenticated", body[:300]))
        time.sleep(delay)

    # 7. Method handling on the login and REST endpoints
    for path in ("/wp-login.php", "/wp-json/", "/xmlrpc.php"):
        st, hd, _ = _get(host, path, method="OPTIONS")
        a.requests += 1
        allow = hd.get("allow", "")
        if allow and any(m in allow.upper() for m in ("PUT", "DELETE", "TRACE")):
            a.findings.append(Finding(
                "risky-methods", "low", "https://" + host + path, st,
                "Allow header advertises %s" % allow, ""))
        time.sleep(delay)

    # 8. User enumeration via author archives and sitemaps
    for path in ("/?author=1", "/?author=2", "/wp-sitemap.xml", "/sitemap.xml",
                 "/feed/", "/?feed=rss2"):
        st, hd, body = _get(host, path)
        a.requests += 1
        if st in (301, 302) and "author" in path:
            loc = hd.get("location", "")
            if "/author/" in loc:
                a.findings.append(Finding(
                    "user-enumeration", "medium", "https://" + host + path, st,
                    "author archive redirects to %s" % loc, ""))
        if "wp-sitemap" in path and st == 200 and "wp-sitemap" in body:
            users = re.findall(r"<loc>([^<]*?/author/[^<]+)</loc>", body)
            if users:
                a.findings.append(Finding(
                    "user-enumeration", "medium", "https://" + host + path, st,
                    "sitemap lists author archives: %s" % ", ".join(users[:5]), ""))
        time.sleep(delay)

    return a
