"""Survey assets: resolve them, knock once, record what answered.

The engine's previous goal probed 143 assets and found nothing, and nobody could say
afterwards whether that was a clean estate or a broken scanner. This module exists so
that question is answerable: for every asset it records whether the name resolves,
whether anything answers, and what it says about itself.

One DNS lookup and one HTTP request per asset. No crawling, no fuzzing, no payloads.
That is enough to tell a dead wildcard from a live estate, and it is the least a
researcher can do while still learning the shape of the ground.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from kataha.util.dns import lookup

# Asset types a single request can meaningfully touch.
PROBEABLE = frozenset({"url", "wildcard", "api", "cidr"})


@dataclass
class AssetSurvey:
    platform: str
    program: str
    identifier: str
    host: str = ""
    resolves: bool | None = None
    addresses: list[str] = field(default_factory=list)
    # Whether a TCP handshake completed at all. A host that resolves and then times
    # out on 80 and 443 is filtered from this vantage point, not absent: the two
    # facts lead to different conclusions and only one of them is about the target.
    tcp_open: bool | None = None
    tcp_note: str = ""
    status: int | None = None
    title: str = ""
    server: str = ""
    error: str = ""

    @property
    def alive(self) -> bool:
        return self.status is not None and 100 <= self.status < 600

    @property
    def verdict(self) -> str:
        # A name that does not resolve is a DNS answer, not a scanner failure, so
        # it is reported before the error field: "no_dns" and "the probe broke" are
        # different facts and only one of them is about the target.
        if self.resolves is False:
            return "no_dns"
        if self.tcp_open is False:
            return "filtered"
        if self.error:
            return "error"
        if self.status is None:
            return "no_http"
        return "alive"


def hosts_of(identifier: str, limit: int = 6) -> list[str]:
    """Every host a scope entry names, from whatever shape the programme used.

    Entries are not always one host. HackerOne lists
    "*.buddypress.org,bbpress.org,profiles.wordpress.org" as a single asset, and
    Intigriti writes "www.fing.com*" with a trailing star. Treating either as one
    name produced a DNS failure and the failure was recorded as "this asset does
    not exist" -- true of the string, false of the three hosts inside it.
    """
    text = (identifier or "").strip()
    if not text:
        return []

    # A written-out list is several assets that share a row.
    parts: list[str] = []
    for chunk in text.replace(";", ",").replace("\n", ",").split(","):
        chunk = chunk.strip()
        if chunk:
            parts.append(chunk)
    if not parts:
        parts = [text]

    out: list[str] = []
    for chunk in parts:
        if "*." in chunk:
            chunk = chunk.split("*.")[-1]
        chunk = chunk.rstrip("*").strip()
        if "://" in chunk:
            chunk = urlsplit(chunk).hostname or ""
        chunk = chunk.split("/")[0].split(":")[0].strip().strip(".")
        if not chunk or chunk.count(".") < 1 or any(c.isspace() for c in chunk):
            continue
        if chunk.replace(".", "").isdigit():
            continue
        low = chunk.lower()
        if low not in out:
            out.append(low)
        if len(out) >= limit:
            break
    return out


def host_of(identifier: str) -> str:
    """The first host in an entry, or empty when it names none."""
    hosts = hosts_of(identifier, limit=1)
    return hosts[0] if hosts else ""


def survey_asset(survey: AssetSurvey) -> AssetSurvey:
    host = host_of(survey.identifier)
    if not host:
        survey.error = "not a resolvable host"
        return survey
    survey.host = host
    answer = lookup(host)
    survey.resolves = answer.resolves
    survey.addresses = list(answer.addresses)[:4]
    if not answer.resolves:
        survey.error = (answer.error or "does not resolve")[:80]
        return survey

    # Establish whether anything is listening before blaming the HTTP layer.
    opened, note = _tcp_probe(host)
    survey.tcp_open = opened
    survey.tcp_note = note
    if not opened:
        return survey

    # One request, https first because a wildcard usually serves it, falling back
    # to http only when the handshake fails outright.
    for scheme in ("https", "http"):
        outcome = _fetch(scheme + "://" + host + "/")
        if outcome is not None:
            survey.status, survey.title, survey.server = outcome
            return survey
    survey.error = "no response on https or http"
    return survey


def _tcp_probe(host: str, timeout: float = 6.0) -> tuple[bool, str]:
    """Whether a TCP handshake completes on 443 or 80, and why not if it does not."""
    import socket

    notes = []
    for port in (443, 80):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True, "port " + str(port) + " open"
        except socket.timeout:
            notes.append(str(port) + " timed out")
        except ConnectionRefusedError:
            notes.append(str(port) + " refused")
        except OSError as exc:
            notes.append(str(port) + " " + type(exc).__name__)
    return False, ", ".join(notes)


def _fetch(url: str, timeout: float = 12.0):
    """(status, title, server) or None when nothing answered."""
    import re
    import ssl
    import urllib.error
    import urllib.request

    ua = "kataha/0.1 (research; single request)"
    request = urllib.request.Request(url, headers={"User-Agent": ua}, method="GET")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            body = response.read(20000).decode("utf-8", "replace")
            title = ""
            match = re.search(r"<title[^>]*>(.{0,160}?)</title>", body, re.I | re.S)
            if match:
                title = " ".join(match.group(1).split())
            return response.status, title, response.headers.get("Server", "")
    except urllib.error.HTTPError as exc:
        return exc.code, "", exc.headers.get("Server", "") if exc.headers else ""
    except Exception:
        return None


def summarise(surveys: list[AssetSurvey]) -> dict:
    from collections import Counter

    verdicts = Counter(s.verdict for s in surveys)
    servers = Counter(s.server for s in surveys if s.server)
    titles = Counter(s.title for s in surveys if s.title)
    return {
        "assets": len(surveys),
        "verdicts": dict(verdicts.most_common()),
        "alive": verdicts.get("alive", 0),
        "servers": dict(servers.most_common(15)),
        "titles": dict(titles.most_common(15)),
    }
