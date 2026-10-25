"""Latest published version, across the ecosystems OSV covers.

Each registry publishes a different shape: PyPI and npm use JSON with a version
field, Go and NuGet return plain version lists, RubyGems returns an array of
release objects, and Maven Central still serves XML. All of it is public and needs
no token, which keeps verification free and repeatable.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from kataha.core.errors import AdapterError

UA = "kataha/0.1 (+advisory verification)"
_XML_VERSION = re.compile(r"<version>([^<]+)</version>")


@dataclass
class Release:
    ecosystem: str
    package: str
    version: str = ""
    error: str = ""

    @property
    def known(self) -> bool:
        return bool(self.version) and not self.error


def parse_go_list(text: str) -> str:
    """proxy.golang.org returns one version per line, unordered."""
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return lines[-1] if lines else ""


def parse_rubygems(payload) -> str:
    """A list of release objects; the first entry is the newest."""
    if not isinstance(payload, list) or not payload:
        return ""
    first = payload[0]
    return str((first or {}).get("number") or "")


def parse_nuget(payload) -> str:
    versions = (payload or {}).get("versions") or []
    return str(versions[-1]) if versions else ""


def parse_maven(xml: str) -> str:
    """maven-metadata.xml lists versions oldest first; latest is also present."""
    match = re.search(r"<latest>([^<]+)</latest>", xml or "")
    if match:
        return match.group(1).strip()
    versions = _XML_VERSION.findall(xml or "")
    return versions[-1].strip() if versions else ""


class JsonRegistry:
    def __init__(self, timeout: float = 20.0, cache=None, offline: bool = False) -> None:
        self.timeout = timeout
        # Offline must reach the registry too. Otherwise --offline still spends
        # network calls looking up version lists, and a sweep that was supposed to
        # work from disk quietly waits on the network instead.
        self.offline = offline
        # Version lists change rarely and every comparison needs one, so caching
        # them turns a corpus sweep from hundreds of requests into dozens.
        if cache is None:
            from kataha.util.cache import HttpCache

            cache = HttpCache(ttl=86400, user_agent=UA)
        self.cache = cache

    def versions(self, ecosystem: str, package: str) -> list[str]:
        """Every published version, or an empty list when the registry cannot say."""
        eco = (ecosystem or "").lower()
        try:
            if eco in ("pip", "pypi", "python"):
                payload = self.cache.get_json(self._pypi_url(package), offline=self.offline)
                return list(((payload or {}).get("releases") or {}).keys())
            if eco in ("npm", "node", "javascript"):
                payload = self.cache.get_json(self._npm_url(package), offline=self.offline)
                return list(((payload or {}).get("versions") or {}).keys())
            if eco == "go":
                text = self._get_text(self._go_url(package))
                return [line.strip() for line in text.splitlines() if line.strip()]
            if eco in ("rubygems", "gem"):
                payload = self._get_json(self._rubygems_url(package))
                return [str((entry or {}).get("number") or "") for entry in payload or []]
            if eco == "nuget":
                payload = self._get_json(self._nuget_url(package))
                return list((payload or {}).get("versions") or [])
            if eco == "maven":
                text = self._get_text(self._maven_url(package))
                return _XML_VERSION.findall(text)
            if eco in ("crates", "cargo"):
                payload = self.cache.get_json(
                    "https://crates.io/api/v1/crates/" + package,
                    offline=self.offline,
                )
                versions = ((payload or {}).get("versions") or [])
                return [str((v or {}).get("num") or "") for v in versions]
        except (AdapterError, OSError):
            return []
        return []

    def latest(self, ecosystem: str, package: str) -> Release:
        eco = (ecosystem or "").lower()
        try:
            if eco in ("pip", "pypi", "python"):
                return self._json_release(eco, package, self._pypi_url(package), self._pypi_version)
            if eco in ("npm", "node", "javascript"):
                return self._json_release(eco, package, self._npm_url(package), self._npm_version)
            if eco == "go":
                text = self._get_text(self._go_url(package))
                return Release(eco, package, version=parse_go_list(text))
            if eco in ("rubygems", "gem"):
                payload = self._get_json(self._rubygems_url(package))
                return Release(eco, package, version=parse_rubygems(payload))
            if eco == "nuget":
                payload = self._get_json(self._nuget_url(package))
                return Release(eco, package, version=parse_nuget(payload))
            if eco == "maven":
                text = self._get_text(self._maven_url(package))
                return Release(eco, package, version=parse_maven(text))
        except AdapterError as exc:
            return Release(ecosystem=eco, package=package, error=str(exc))
        return Release(ecosystem=eco, package=package, error="unsupported ecosystem " + repr(eco))

    # -- urls --------------------------------------------------------------

    def _pypi_url(self, package: str) -> str:
        return "https://pypi.org/pypi/" + urllib.parse.quote(package) + "/json"

    def _npm_url(self, package: str) -> str:
        return "https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@")

    def _go_url(self, package: str) -> str:
        # The proxy expects the module path with a literal /@v/list suffix.
        return "https://proxy.golang.org/" + package + "/@v/list"

    def _rubygems_url(self, package: str) -> str:
        return "https://rubygems.org/api/v1/versions/" + urllib.parse.quote(package) + ".json"

    def _nuget_url(self, package: str) -> str:
        return "https://api.nuget.org/v3-flatcontainer/" + package.lower() + "/index.json"

    def _maven_url(self, package: str) -> str:
        group, _, artifact = package.partition(":")
        if not artifact:
            raise AdapterError("maven needs group:artifact, got " + repr(package))
        return (
            "https://repo1.maven.org/maven2/"
            + group.replace(".", "/") + "/" + artifact + "/maven-metadata.xml"
        )

    # -- parsing -----------------------------------------------------------

    def _json_release(self, eco, package, url, extract) -> Release:
        payload = self._get_json(url)
        version = extract(payload)
        if not version:
            return Release(eco, package, error="registry returned no version")
        return Release(eco, package, version=version)

    def _pypi_version(self, payload) -> str:
        return str(((payload or {}).get("info") or {}).get("version") or "")

    def _npm_version(self, payload) -> str:
        return str(((payload or {}).get("dist-tags") or {}).get("latest") or "")

    def _get_json(self, url: str):
        raw = self._get_text(url)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            raise AdapterError(url + " did not return JSON") from None

    def _get_text(self, url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise AdapterError(url + " returned " + str(exc.code)) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AdapterError(url + " unreachable: " + str(exc)) from None
