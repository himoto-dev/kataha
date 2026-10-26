"""Read a Bugcrowd engagement's scope by rendering the page.

Six HTTP paths fail. The JSON endpoints return 404, 406 and the SPA shell; the public
page is a 106 KB shell with zero occurrences of "in scope". None of that means scope is
unreachable -- it means scope is not served to a client that does not run the application.

The method that works:

    1. load the engagement page with the session cookies
    2. click the anchor whose href is '#targets'
    3. read the rendered text

That is the whole trick, and it took thirty-six rounds to find because every earlier
attempt changed the URL instead of the kind of client.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

SCOPE_ANCHOR = "a[href='#targets']"

@dataclass(frozen=True)
class Engagement:
    """What a rendered engagement page discloses."""

    slug: str
    text: str

    @property
    def has_scope(self) -> bool:
        return "In Scope" in self.text

    def reward_chart(self) -> dict[str, str]:
        """The P1..P4 bands, as written. Empty when the page shows none."""
        out: dict[str, str] = {}
        for line in self.text.splitlines():
            line = line.strip()
            if len(line) > 2 and line[0] == "P" and line[1].isdigit() and line[2] == " ":
                out.setdefault(line[0:2], "")
            elif out and "$" in line and not out[list(out)[-1]]:
                out[list(out)[-1]] = line
        return out

def _cookies(session_path: str | Path) -> list[dict]:
    raw = json.loads(Path(session_path).read_text(encoding="utf-8"))
    # The file holds cookie name -> value at the top level, not a nested list.
    # Assuming the nested shape produced "cookie present: False" once already.
    return [{"name": k, "value": v, "domain": ".bugcrowd.com", "path": "/"}
            for k, v in raw.items() if isinstance(v, str)]

def read_scope(slug: str, session_path: str | Path = "bugcrowd_session.json",
               timeout_ms: int = 60_000) -> Engagement:
    """Render one engagement and return its scope text.

    Requires playwright with a chromium build. Raises nothing about the target:
    a failure here is a failure of this client, not a fact about Bugcrowd.
    """
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            ctx = browser.new_context()
            ctx.add_cookies(_cookies(session_path))
            page = ctx.new_page()
            page.goto(f"https://bugcrowd.com/engagements/{slug}",
                      wait_until="networkidle", timeout=timeout_ms)
            page.click(SCOPE_ANCHOR)
            page.wait_for_timeout(2_500)
            return Engagement(slug=slug, text=page.inner_text("body"))
        finally:
            browser.close()
