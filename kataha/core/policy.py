"""Scope policy -- the gate every scanner must pass.

This module is pure: no network, no disk. That is deliberate. A scope decision
must be replayable from recorded programme data, and it must be testable without
standing up an adapter.

Two rules are non-negotiable and encoded here rather than left to callers:

1. **Fail closed.** An empty scope denies everything. It never means "no
   restrictions"; a programme we failed to parse must not become a licence.
2. **Exclusion beats inclusion.** A host listed in both is out.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlsplit


class AssetKind(str, Enum):
    URL = "url"
    DOMAIN = "domain"
    WILDCARD = "wildcard"
    IP = "ip_address"
    CIDR = "cidr"
    API = "api"
    SOURCE = "source_code"
    OTHER = "other"

    @classmethod
    def parse(cls, raw: str) -> "AssetKind":
        v = (raw or "").strip().lower()
        for kind in cls:
            if kind.value == v:
                return kind
        if v in ("ip", "ipaddress"):
            return cls.IP
        if v in ("website", "web"):
            return cls.URL
        return cls.OTHER


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    asset: str = ""

    def __bool__(self) -> bool:
        return self.allowed


@dataclass
class _Rule:
    kind: AssetKind
    pattern: str
    handle: str = ""


def normalize_host(value: str) -> str:
    """Lowercase, strip scheme, port, path, and a trailing dot.

    A trailing dot is a fully-qualified form of the same name, so treating
    "example.com." as different from "example.com" would be a bypass.
    """
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        host = urlsplit(raw).hostname or ""
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0]
        if host.count(":") == 1 and not host.startswith("["):
            host = host.split(":", 1)[0]
    return host.strip().rstrip(".").lower()


def _wildcard_match(pattern: str, host: str, allow_deep: bool = True) -> bool:
    """Match a "*.example.com" rule against a host.

    The apex itself is never matched by a wildcard: a programme that writes
    "*.example.com" has not scoped example.com, and assuming otherwise is the
    single most common way a scanner leaves scope.
    """
    suffix = pattern[2:] if pattern.startswith("*.") else pattern
    if not suffix or not host.endswith("." + suffix):
        return False
    label_count = host[: -(len(suffix) + 1)].count(".") + 1
    return label_count >= 1 if allow_deep else label_count == 1


class Scope:
    """The set of things a programme permits, plus what it forbids."""

    def __init__(self, handle: str = "", allow_deep_wildcards: bool = True) -> None:
        self.handle = handle
        self.allow_deep_wildcards = allow_deep_wildcards
        self._in: list[_Rule] = []
        self._out: list[_Rule] = []

    # -- construction ------------------------------------------------------

    def add_asset(self, identifier: str, kind: str = "") -> None:
        rule = self._make_rule(identifier, kind)
        if rule is not None:
            self._in.append(rule)

    def add_exclusion(self, identifier: str, kind: str = "") -> None:
        rule = self._make_rule(identifier, kind)
        if rule is not None:
            self._out.append(rule)

    def _make_rule(self, identifier: str, kind: str) -> _Rule | None:
        raw = (identifier or "").strip()
        if not raw:
            return None
        guessed = AssetKind.parse(kind)
        if guessed is AssetKind.OTHER or not kind:
            guessed = _guess_kind(raw)
        return _Rule(kind=guessed, pattern=raw)

    # -- queries -----------------------------------------------------------

    @property
    def is_empty(self) -> bool:
        return not self._in

    @property
    def in_scope_count(self) -> int:
        return len(self._in)

    @property
    def exclusion_count(self) -> int:
        return len(self._out)

    def allows(self, target: str) -> Decision:
        """Decide whether `target` may be touched.

        Order matters: exclusions are evaluated first and win outright.
        """
        host = normalize_host(target)
        if not host:
            return Decision(False, "empty target")

        for rule in self._out:
            if self._matches(rule, host, target):
                return Decision(False, f"excluded by {rule.pattern!r}", rule.pattern)

        if self.is_empty:
            return Decision(
                False,
                "scope is empty: nothing is authorised (fail closed)",
            )

        for rule in self._in:
            if self._matches(rule, host, target):
                return Decision(True, f"in scope via {rule.pattern!r}", rule.pattern)

        return Decision(False, "not listed in scope")

    def _matches(self, rule: _Rule, host: str, original: str) -> bool:
        pat = rule.pattern.strip()
        if rule.kind is AssetKind.WILDCARD or pat.startswith("*."):
            return _wildcard_match(pat.lower(), host, self.allow_deep_wildcards)
        if rule.kind is AssetKind.DOMAIN:
            return normalize_host(pat) == host
        if rule.kind is AssetKind.CIDR:
            return _cidr_match(pat, original)
        if rule.kind is AssetKind.IP:
            return normalize_host(pat) == host
        # URL and everything else fall back to host comparison, which is the
        # only part of a URL a scanner can be authorised to touch.
        return normalize_host(pat) == host

    def __repr__(self) -> str:
        return (
            f"Scope(handle={self.handle!r}, in={len(self._in)}, "
            f"out={len(self._out)}, empty={self.is_empty})"
        )


def _cidr_match(pattern: str, target: str) -> bool:
    try:
        net = ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False
    host = normalize_host(target)
    try:
        return ipaddress.ip_address(host) in net
    except ValueError:
        return False


def _guess_kind(raw: str) -> AssetKind:
    if raw.startswith("*."):
        return AssetKind.WILDCARD
    if "/" in raw and re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", raw):
        return AssetKind.CIDR
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", normalize_host(raw)):
        return AssetKind.IP
    if "://" in raw:
        return AssetKind.URL
    return AssetKind.DOMAIN