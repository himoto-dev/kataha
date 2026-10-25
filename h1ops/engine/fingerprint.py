"""Software fingerprinting: identify products and versions from responses.

Versions come from response headers, meta tags, asset query strings, cookie
names and error pages. Each recovered (product, version) pair is a candidate
input for CVE matching.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# (header name, regex with one version group, product)
HEADER_PATTERNS = (
    ("server", r"nginx(?:/([0-9]+\.[0-9]+\.[0-9]+))?", "nginx"),
    ("server", r"Apache(?:/([0-9]+\.[0-9]+\.[0-9]+))?", "apache httpd"),
    ("server", r"Microsoft-IIS(?:/([0-9]+\.[0-9]+))?", "microsoft iis"),
    ("server", r"LiteSpeed", "litespeed"),
    ("server", r"OpenResty/([0-9.]+)", "openresty"),
    ("server", r"gunicorn/([0-9.]+)", "gunicorn"),
    ("server", r"Jetty\(([0-9.]+)", "jetty"),
    ("server", r"Tomcat/([0-9.]+)", "tomcat"),
    ("server", r"Cowboy", "cowboy"),
    ("server", r"uvicorn", "uvicorn"),
    ("server", r"Werkzeug/([0-9.]+)", "werkzeug"),
    ("server", r"Kestrel", "kestrel"),
    ("server", r"envoy", "envoy"),
    ("server", r"Varnish", "varnish"),
    ("server", r"cloudflare", "cloudflare"),
    ("server", r"AmazonS3", "amazon s3"),
    ("x-powered-by", r"PHP/([0-9]+\.[0-9]+\.[0-9]+)", "php"),
    ("x-powered-by", r"ASP\.NET", "asp.net"),
    ("x-powered-by", r"Express", "express"),
    ("x-powered-by", r"Next\.js", "next.js"),
    ("x-powered-by", r"Nuxt", "nuxt"),
    ("x-aspnet-version", r"([0-9.]+)", "asp.net"),
    ("x-drupal-cache", r".*", "drupal"),
    ("x-generator", r"Drupal ([0-9.]+)", "drupal"),
    ("x-generator", r"WordPress ([0-9.]+)", "wordpress"),
    ("x-powered-by", r"PleskLin", "plesk"),
    ("via", r"varnish", "varnish"),
    ("server", r"openresty(?:/([0-9.]+))?", "openresty"),
    ("server", r"gunicorn(?:/([0-9.]+))?", "gunicorn"),
    ("server", r"uvicorn", "uvicorn"),
    ("server", r"waitress", "waitress"),
    ("server", r"Python/([0-9.]+)", "python"),
    ("server", r"TwistedWeb(?:/([0-9.]+))?", "twisted"),
    ("x-generator", r"([A-Za-z]+) ?([0-9.]+)", "generator"),
    ("x-drupal-dynamic-cache", r".*", "drupal"),
    ("x-drupal-cache", r".*", "drupal"),
    ("x-drupal-cache-contexts", r".*", "drupal"),
    ("x-rack-cache", r".*", "rack"),
    ("x-shopify-stage", r".*", "shopify"),
    ("x-shopid", r".*", "shopify"),
    ("x-magento-cache-debug", r".*", "magento"),
    ("x-served-by", r"cache-([a-z0-9]+)", "fastly"),
    ("x-amz-cf-id", r".*", "cloudfront"),
    ("x-vercel-id", r".*", "vercel"),
    ("x-nf-request-id", r".*", "netlify"),
    ("x-azure-ref", r".*", "azure"),
    ("x-ms-request-id", r".*", "azure"),
    ("x-goog-generation", r".*", "google cloud storage"),
    ("x-guploader-uploadid", r".*", "google cloud storage"),
    ("x-timer", r".*", "fastly"),
)

# meta generator and inline version markers in HTML
HTML_PATTERNS = (
    (r'<meta name="generator" content="WordPress ([0-9.]+)"', "wordpress"),
    (r'<meta name="generator" content="Drupal ([0-9.]+)"', "drupal"),
    (r'<meta name="generator" content="Joomla!?\s*([0-9.]+)?"', "joomla"),
    (r'<meta name="generator" content="TYPO3\s*([0-9.]+)?"', "typo3"),
    (r'content="Shopify"', "shopify"),
    (r'<meta name="generator" content="([^"]{2,60})"', None),

    (r"/wp-content/themes/([a-zA-Z0-9_\-]+)/", None),
    (r"/wp-content/plugins/([a-zA-Z0-9_\-]+)/", None),
    (r"jquery[.\-]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js", "jquery"),
    (r"bootstrap[.\-]([0-9]+\.[0-9]+\.[0-9]+)", "bootstrap"),
    (r"react@([0-9]+\.[0-9]+\.[0-9]+)", "react"),
    (r"angular[.\-]([0-9]+\.[0-9]+\.[0-9]+)", "angular"),
    (r"vue@([0-9]+\.[0-9]+\.[0-9]+)", "vue"),
    (r"next/dist|__NEXT_DATA__", "next.js"),
    (r"__NUXT__|_nuxt/", "nuxt"),
    (r"laravel_session", "laravel"),
    (r"django|csrfmiddlewaretoken", "django"),
    (r"rails|_rails_session", "ruby on rails"),
    (r"JSESSIONID", "java"),
    (r"PHPSESSID", "php"),
    (r"ASP\.NET_SessionId", "asp.net"),
    (r"ci_session", "codeigniter"),
    (r"Symfony", "symfony"),
    (r"grafana", "grafana"),
    (r"jenkins", "jenkins"),
    (r"GitLab", "gitlab"),
    (r"Kibana", "kibana"),
    (r"Elasticsearch", "elasticsearch"),
    (r"wp-content/(?:plugins|themes)/([a-zA-Z0-9_\-]+)/[^\"']*\?ver=([0-9.]+)", None),
    (r"/(?:static|assets)/[^\"']*?([a-zA-Z0-9_\-]+)[.\-]([0-9]+\.[0-9]+\.[0-9]+)\.(?:min\.)?(?:js|css)", None),
    (r'content="([A-Za-z][A-Za-z0-9 ]{2,30}) ([0-9]+\.[0-9.]+)"', None),
    (r"Drupal\.settings", "drupal"),
    (r'"drupalSettings"', "drupal"),
    (r"joomla", "joomla"),
    (r"magento", "magento"),
    (r"shopify", "shopify"),
    (r"typo3", "typo3"),
    (r"contao", "contao"),
    (r"craftcms|Craft CMS", "craft cms"),
    (r"strapi", "strapi"),
    (r"ghost", "ghost"),
    (r"wix\.com", "wix"),
    (r"squarespace", "squarespace"),
    (r"webflow", "webflow"),
)

# Cookie names that identify a stack
COOKIE_STACK = {
    "jsessionid": "java",
    "phpsessid": "php",
    "asp.net_sessionid": "asp.net",
    "laravel_session": "laravel",
    "ci_session": "codeigniter",
    "_rails_session": "ruby on rails",
    "django_session": "django",
    "connect.sid": "express",
    "wp-settings": "wordpress",
    "wordpress_logged_in": "wordpress",
}

ERROR_PATTERNS = (
    (r"Werkzeug/([0-9.]+)", "werkzeug"),
    (r"Apache/([0-9.]+)", "apache httpd"),
    (r"nginx/([0-9.]+)", "nginx"),
    (r"PHP/([0-9.]+)", "php"),
    (r"Microsoft-IIS/([0-9.]+)", "microsoft iis"),
)


@dataclass
class Product:
    name: str
    version: str = ""
    source: str = ""
    confidence: float = 0.5

    def key(self) -> str:
        return "%s|%s" % (self.name.lower(), self.version)

    def as_dict(self) -> dict:
        return {"name": self.name, "version": self.version,
                "source": self.source, "confidence": self.confidence}


@dataclass
class Fingerprint:
    host: str
    url: str = ""
    products: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    title: str = ""

    def add(self, name: str, version: str = "", source: str = "", confidence: float = 0.5) -> None:
        if not name:
            return
        name = name.strip().lower()
        for p in self.products:
            if p.name == name and (p.version == version or not version):
                return
        self.products.append(Product(name, version, source, confidence))

    def versioned(self) -> list:
        return [p for p in self.products if p.version]

    def as_dict(self) -> dict:
        return {"host": self.host, "url": self.url, "title": self.title,
                "products": [p.as_dict() for p in self.products]}


def fingerprint_headers(host: str, headers: dict, url: str = "") -> Fingerprint:
    fp = Fingerprint(host=host, url=url)
    lower = {k.lower(): v for k, v in (headers or {}).items()}
    fp.headers = {k: str(v)[:200] for k, v in lower.items()}

    for header, pattern, product in HEADER_PATTERNS:
        value = lower.get(header, "")
        if not value:
            continue
        m = re.search(pattern, value, re.I)
        if m:
            version = m.group(1) if m.groups() else ""
            fp.add(product, version, "header:" + header, 0.75 if version else 0.5)

    for cookie in (lower.get("set-cookie") or "").split(","):
        name = cookie.split("=")[0].strip().lower()
        if name in COOKIE_STACK:
            fp.add(COOKIE_STACK[name], "", "cookie:" + name, 0.4)
    return fp


def fingerprint_body(fp: Fingerprint, html: str) -> Fingerprint:
    for pattern, product in HTML_PATTERNS:
        m = re.search(pattern, html or "", re.I)
        if not m:
            continue
        if product is None:
            # Unnamed capture: record the literal but do not treat as a product.
            continue
        version = m.group(1) if m.groups() else ""
        if version and not re.match(r"^[0-9][0-9.]*$", version):
            version = ""
        fp.add(product, version, "html", 0.7 if version else 0.45)
    m = re.search(r"<title[^>]*>(.{0,120}?)</title>", html or "", re.S | re.I)
    if m:
        fp.title = re.sub(r"\s+", " ", m.group(1)).strip()
    return fp


def fingerprint_errors(fp: Fingerprint, body: str) -> Fingerprint:
    for pattern, product in ERROR_PATTERNS:
        m = re.search(pattern, body or "", re.I)
        if m:
            version = m.group(1) if m.groups() else ""
            fp.add(product, version, "error-body", 0.8)
    return fp


def fingerprint(host: str, headers: dict, html: str, url: str = "") -> Fingerprint:
    fp = fingerprint_headers(host, headers, url)
    fingerprint_body(fp, html)
    fingerprint_errors(fp, html)
    return fp