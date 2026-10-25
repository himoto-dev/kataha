"""Latest published version, from PyPI and npm.

Both expose a public JSON document with no authentication, which keeps this
verification step free and repeatable.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from kataha.core.errors import AdapterError

UA = "kataha/0.1 (+advisory verification)"


@dataclass
class Release:
    ecosystem: str
    package: str
    version: str = ""
    error: str = ""

    @property
    def known(self) -> bool:
        return bool(self.version) and not self.error


class JsonRegistry:
    def __init__(self, timeout: float = 20.0) -> None:
        self.timeout = timeout

    def latest(self, ecosystem: str, package: str) -> Release:
        eco = (ecosystem or "").lower()
        try:
            if eco in ("pip", "pypi", "python"):
                return self._pypi(package)
            if eco in ("npm", "node", "javascript"):
                return self._npm(package)
        except AdapterError as exc:
            return Release(ecosystem=eco, package=package, error=str(exc))
        return Release(ecosystem=eco, package=package, error=f"unsupported ecosystem {eco!r}")

    def _pypi(self, package: str) -> Release:
        url = "https://pypi.org/pypi/" + urllib.parse.quote(package) + "/json"
        data = self._get(url)
        version = ((data or {}).get("info") or {}).get("version") or ""
        if not version:
            return Release("pip", package, error="pypi returned no version")
        return Release("pip", package, version=version)

    def _npm(self, package: str) -> Release:
        url = "https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@")
        data = self._get(url)
        version = (((data or {}).get("dist-tags") or {}).get("latest")) or ""
        if not version:
            return Release("npm", package, error="npm returned no latest tag")
        return Release("npm", package, version=version)

    def _get(self, url: str) -> dict:
        req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            raise AdapterError(f"{url} returned {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AdapterError(f"{url} unreachable: {exc}") from None
        except json.JSONDecodeError:
            raise AdapterError(f"{url} did not return JSON") from None
