"""Discover inputs worth mutating: query keys, form fields, JS literals, JSON keys."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field

# Names that appear in almost every app and carry no signal when fuzzed.
NOISE = {
    "utf8", "_method", "authenticity_token", "csrf_token", "csrfmiddlewaretoken",
    "__requestverificationtoken", "_token", "g-recaptcha-response", "commit",
    "q", "query", "search", "keyword", "page", "per_page", "limit", "offset",
    "sort", "order", "direction", "lang", "locale", "language", "theme",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "msclkid", "ref", "referrer",
}

# Names that, if present, are worth prioritising.
HIGH_VALUE = re.compile(
    r"(id|uid|user|account|order|invoice|doc|file|path|url|uri|redirect|next|"
    r"return|callback|target|dest|host|domain|email|token|key|secret|admin|"
    r"role|perm|group|tenant|org|project|report|export|download|upload|cmd|exec|"
    r"template|view|page_id|post_id|item_id|product_id|price|amount|qty)",
    re.I,
)

FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<(?:input|select|textarea)\b[^>]*>", re.I)
NAME_RE = re.compile(r"""name\s*=\s*["']([^"']+)["']""", re.I)
ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.I)
QUERY_RE = re.compile(r"""[?&]([a-zA-Z0-9_\-\[\]]{1,40})=""")
JS_KEY_RE = re.compile(r"""["']([a-zA-Z_][a-zA-Z0-9_]{1,30})["']\s*:""")
JSON_KEY_RE = re.compile(r'"([a-zA-Z_][a-zA-Z0-9_]{1,30})"\s*:')


@dataclass
class Surface:
    url: str
    query_params: list[str] = field(default_factory=list)
    form_params: list[str] = field(default_factory=list)
    form_actions: list[str] = field(default_factory=list)
    js_keys: list[str] = field(default_factory=list)

    def all_params(self) -> list[str]:
        seen: set[str] = set()
        ordered: list[str] = []

        def push(names: list[str]) -> None:
            for n in names:
                low = n.lower()
                if low in seen or low in NOISE or len(n) > 40:
                    continue
                seen.add(low)
                ordered.append(n)

        # High-value names first so a request budget is spent well.
        push([p for p in self.query_params + self.form_params + self.js_keys if HIGH_VALUE.search(p)])
        push(self.query_params)
        push(self.form_params)
        push(self.js_keys)
        return ordered

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "query_params": self.query_params,
            "form_params": self.form_params,
            "form_actions": self.form_actions,
            "js_keys": self.js_keys[:60],
            "ranked": self.all_params()[:40],
        }


def from_url(url: str) -> Surface:
    parts = urllib.parse.urlsplit(url)
    keys = [k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)]
    return Surface(url=url, query_params=list(dict.fromkeys(keys)))


def from_html(url: str, html: str) -> Surface:
    s = from_url(url)
    for form in FORM_RE.finditer(html):
        block = form.group(1)
        action = ACTION_RE.search(form.group(0))
        if action:
            s.form_actions.append(urllib.parse.urljoin(url, action.group(1)))
        for inp in INPUT_RE.finditer(block):
            m = NAME_RE.search(inp.group(0))
            if m and m.group(1) not in s.form_params:
                s.form_params.append(m.group(1))
    for m in QUERY_RE.finditer(html):
        if m.group(1) not in s.query_params:
            s.query_params.append(m.group(1))
    return s


def from_js(url: str, js: str, surface: Surface | None = None) -> Surface:
    s = surface or from_url(url)
    for m in JS_KEY_RE.finditer(js[:400_000]):
        key = m.group(1)
        if key not in s.js_keys and not key.startswith("__"):
            s.js_keys.append(key)
    return s


def from_json(url: str, text: str, surface: Surface | None = None) -> Surface:
    """Pull key names out of a JSON response so they can be fuzzed as params."""
    s = surface or from_url(url)
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        for m in JSON_KEY_RE.finditer(text[:100_000]):
            if m.group(1) not in s.js_keys:
                s.js_keys.append(m.group(1))
        return s

    def walk(node, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and k not in s.js_keys:
                    s.js_keys.append(k)
                walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node[:8]:
                walk(item, depth + 1)

    walk(doc)
    return s
