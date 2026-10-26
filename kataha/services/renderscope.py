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
import re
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
        """Whether a scope section rendered at all.

        The first version was `"In Scope" in self.text`, a case-sensitive substring
        test. It reported 0 for vinted-uab-mbb, a page whose body contains
        'Out of scope', 'Scope' three times and a P1..P4 reward chart -- a scope
        section that rendered under a different heading.

        So the test is now on markers only a scope section produces, and it does
        not depend on capitalisation.
        """
        low = self.text.lower()
        return "out of scope" in low or "in scope" in low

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

# The rendered scope is a list of target-group panels. Each carries a pill saying
# whether the group is in or out of scope, and a table of rows beneath it. Reading
# the pill is the difference between a host-shaped string and a target.
SCOPE_ROWS_JS = """() => {
  const out = [];
  for (const grp of document.querySelectorAll('div.cc-target-grp')) {
    const pill = grp.querySelector('span.cc-scope-pill');
    const scope = (pill ? pill.innerText : '').trim();
    for (const tr of grp.querySelectorAll('tr')) {
      const cells = [...tr.querySelectorAll('td')].map(c => (c.innerText || '').trim());
      if (cells.length < 2) continue;
      const name = cells[0];
      if (!name || /^Name$/i.test(name)) continue;
      out.push({scope: scope, name: name, tags: cells[1] || ''});
    }
  }
  return out;
}"""


@dataclass(frozen=True)
class TargetRow:
    """One row of a rendered scope table, with the pill that governs it."""

    name: str
    tags: str
    scope: str

    @property
    def in_scope(self) -> bool:
        return self.scope.strip().lower() == "in scope"


def read_targets(slug: str, session_path: str | Path = "bugcrowd_session.json",
                 timeout_ms: int = 60_000) -> list[TargetRow]:
    """Every scope row for one engagement, each with its in/out marker.

    Returns rows, not hosts. A host is only a target if the pill above it says so,
    and deciding that from the pill is the whole point of reading the DOM rather
    than scanning the text.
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
            rows = page.evaluate(SCOPE_ROWS_JS)
            return [TargetRow(name=r["name"], tags=r["tags"], scope=r["scope"])
                    for r in rows]
        finally:
            browser.close()

_HOST = re.compile(
    r"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|ai|dev|app|so|me|tv|mx|ar|br|uk|de|fr|nl|be|es|it|se|fi|eu|au|in|cc|sh)"
    r"(?:\.[a-z]{2})?",
    re.IGNORECASE,
)

def host_of(name: str) -> str | None:
    """The single host this row names, or None when the row is ambiguous.

    The first attempt required exactly one regex match and rejected all 23 rows:
    'ddosportal.optus.com.au' matched both as '.com' and as '.com.au', so the set had
    two members. Take the longest match at each starting point instead, then require
    one distinct result.
    """
    spans = []
    for m in _HOST.finditer(name):
        spans.append((m.start(), m.end(), m.group(0).lower().rstrip(".")))
    # Keep only maximal matches: drop any span contained in another.
    maximal = [s for s in spans
               if not any(o is not s and o[0] <= s[0] and s[1] <= o[1] and
                          (o[0] < s[0] or s[1] < o[1]) for o in spans)]
    found = {s[2] for s in maximal}
    if len(found) != 1:
        return None
    return found.pop()
