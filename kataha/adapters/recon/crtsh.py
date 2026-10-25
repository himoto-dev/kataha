"""Certificate-transparency lookups against crt.sh.

crt.sh is a public index over the CT logs. Querying it is a request to crt.sh, not
to the target, so this stays passive. It is also slow and frequently rate-limited,
which is why the caller gets a plain list and decides what to do about emptiness.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from kataha.core.errors import AdapterError

UA = "kataha/0.1 (+passive CT lookup)"
BASE = "https://crt.sh/"


class CrtSh:
    def __init__(self, base_url: str = BASE, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = timeout

    def lookup(self, apex: str, include_subdomains: bool = True) -> list[dict]:
        query = ("%." if include_subdomains else "") + apex
        url = self.base_url + "?q=" + urllib.parse.quote(query) + "&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise AdapterError(f"crt.sh returned {exc.code} for {apex}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AdapterError(f"crt.sh unreachable for {apex}: {exc}") from None
        if not raw.strip():
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise AdapterError("crt.sh returned something that is not JSON") from None
        if not isinstance(data, list):
            return []
        return data
