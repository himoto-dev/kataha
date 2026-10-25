"""Positive controls for the scanning rules.

A rule that silently stopped matching reports a clean target. That happened twice
in this project: the JavaScript-discovery pattern only accepted quoted attributes
and found zero scripts on a page with fifteen of them, and the sibling analysis
returned nothing for weeks because a threshold made its guard set empty.

The fix is the same one used for the OIDC work earlier: no harness result is
believed unless a positive control passes in the same run. Each control below is a
recorded observation that *must* produce a candidate. If one does not, the run says
the rule is broken instead of saying the target is clean.
"""

from __future__ import annotations

from dataclasses import dataclass

from kataha.services.jsassets import script_urls
from kataha.services.webaudit import PROBE_ORIGIN, Observation, analyse


@dataclass
class Control:
    name: str
    rule: str
    ok: bool
    detail: str


def _cors_observation() -> Observation:
    return Observation(
        url="https://control.invalid/cors",
        status=200,
        headers={
            "access-control-allow-origin": PROBE_ORIGIN,
            "access-control-allow-credentials": "true",
        },
    )


def _secret_observation() -> Observation:
    return Observation(
        url="https://control.invalid/secret",
        status=200,
        body="var k = 'AKIAABCDEFGHIJKLMNOP';",
    )


def _encoded_observation() -> Observation:
    import base64

    blob = base64.b64encode(b"abcdefghij0123456789:ABCDEFGHIJ0123456789ab").decode()
    return Observation(
        url="https://control.invalid/encoded",
        status=200,
        body='ELASTIC_KEY="' + blob + '"',
    )


def _cookie_observation() -> Observation:
    return Observation(
        url="https://control.invalid/cookie",
        status=200,
        headers={"set-cookie": "session=abc123; Path=/"},
    )


def _takeover_observation() -> Observation:
    return Observation(
        url="https://control.invalid/takeover",
        status=404,
        body="<Error><Code>NoSuchBucket</Code></Error>",
    )


def run_controls() -> list[Control]:
    """Every rule must fire on its fixture. A failure means the rule is dead."""
    checks: list[Control] = []

    def expect(name: str, rule: str, obs: Observation) -> None:
        try:
            patterns = {c.pattern for c in analyse(obs)}
        except Exception as exc:  # a rule that raises is also a broken rule
            checks.append(Control(name, rule, False, f"raised {type(exc).__name__}: {exc}"))
            return
        checks.append(
            Control(
                name,
                rule,
                rule in patterns,
                "fired" if rule in patterns else f"did not fire (got {sorted(patterns)})",
            )
        )

    expect("cors reflection", "cors_credentials_reflection", _cors_observation())
    expect("plain secret", "exposed_secret", _secret_observation())
    expect("encoded credential", "exposed_credential_pair", _encoded_observation())
    expect("weak cookie", "weak_cookie", _cookie_observation())
    expect("takeover body", "subdomain_takeover", _takeover_observation())

    # Discovery rules are controls too: a page with both quoted and unquoted src
    # must yield both, because the unquoted form is what went unnoticed.
    html = '<script src="/a.js"></script><script type=module src=/b.js></script>'
    found = script_urls("https://control.invalid/", html)
    checks.append(
        Control(
            "script discovery",
            "jsassets",
            len(found) == 2,
            f"found {len(found)} of 2 ({found})",
        )
    )
    return checks


def broken(checks: list[Control]) -> list[Control]:
    return [c for c in checks if not c.ok]


def report(checks: list[Control]) -> str:
    """One line per control, and a verdict that cannot be mistaken for clean."""
    lines = [f"positive controls: {len(checks) - len(broken(checks))}/{len(checks)} passing"]
    for c in checks:
        mark = "ok  " if c.ok else "DEAD"
        lines.append(f"  [{mark}] {c.name:<22} {c.detail}")
    dead = broken(checks)
    if dead:
        lines.append(
            "  VERDICT: " + str(len(dead)) + " rule(s) are not working; a zero-finding "
            "result from this run would mean nothing"
        )
    return "\n".join(lines)
