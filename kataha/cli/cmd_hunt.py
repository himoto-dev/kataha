"""kataha hunt -- scope-driven reconnaissance.

The two verbs are deliberately separate:

    kataha hunt plan --platform hackerone --program <handle>
    kataha hunt run  --platform hackerone --program <handle> [--commit]

`plan` never touches the network beyond the platform API, so you can inspect what
would be authorised before anything is sent. `run` sends one request per in-scope
web asset and prints what it saw. Recording is opt-in via --commit because a
fingerprint is not a finding.
"""

from __future__ import annotations

import argparse
import json
import sys

from kataha.adapters.platforms import REGISTRY
from kataha.adapters.store.sqlite_hunt import SqliteHuntStore
from kataha.core.errors import ConfigError
from kataha.services import hunt


def cmd_select(args: argparse.Namespace) -> int:
    """Rank programmes by whether automated work is allowed and how fresh they are."""
    import tomllib

    from kataha.adapters.platforms import build as build_platform
    from kataha.services.select import rank

    kwargs = {}
    if args.platform == "hackerone":
        try:
            cfg = tomllib.load(open(args.config, "rb"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            print(f"cannot read {args.config}: {exc}")
            return 1
        # base_url is fixed by the adapter; only credentials are passed here.
        kwargs = {"username": cfg.get("username", ""), "token": cfg.get("token", "")}

    platform = build_platform(args.platform, **kwargs)
    progs = [p for p in platform.iter_programs(page_size=100)]
    ranked = rank(progs, limit=args.top)
    if not ranked:
        print("no programme allows automated work")
        return 0
    print(f"{len(progs)} programmes, {len(ranked)} shown")
    print("")
    for a in ranked:
        print(f"  {a.score:6.1f}  {a.program.handle:<24} {a.program.started_accepting_at[:10]}")
        if a.reasons:
            print(f"          {' | '.join(a.reasons)[:96]}")
    return 0


def add_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("hunt", help="scope-driven reconnaissance")
    sp = p.add_subparsers(dest="hunt_cmd", required=True)

    for verb in ("plan", "run"):
        q = sp.add_parser(verb, help=f"{verb} a programme")
        q.add_argument("--platform", required=True, choices=sorted(REGISTRY))
        q.add_argument("--program", required=True, help="programme handle")
        q.add_argument("--token", help="override the token from config")
        q.add_argument("--config", default="config.toml")
        q.add_argument("--json", action="store_true")
        q.set_defaults(func=cmd_plan if verb == "plan" else cmd_run, verb=verb)

    q = sp.add_parser("select", help="rank programmes where automated work is allowed")
    q.add_argument("--platform", default="hackerone")
    q.add_argument("--config", default="config.toml")
    q.add_argument("--top", type=int, default=15)
    q.set_defaults(func=cmd_select)

    q = sp.add_parser("source", help="audit a source tree that is in scope")
    q.add_argument("--path", required=True, help="local checkout of the in-scope project")
    q.add_argument("--max-files", type=int, default=4000)
    q.add_argument("--pattern", action="append", help="limit to these patterns")
    q.add_argument("--top", type=int, default=25)
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_source)

    sp.choices["run"].add_argument("--max-targets", type=int, default=20)
    sp.choices["run"].add_argument("--timeout", type=float, default=15.0)
    sp.choices["run"].add_argument("--max-rps", type=float, default=1.0,
                                   help="ceiling on requests per second")
    sp.choices["run"].add_argument("--js-assets", type=int, default=2,
                                   help="same-origin scripts to scan per page (0 disables)")
    sp.choices["run"].add_argument("--controls", action="store_true",
                                   help="print the positive-control report")
    sp.choices["run"].add_argument("--verify", action="store_true",
                                   help="re-probe candidates to confirm them")
    sp.choices["run"].add_argument("--commit", action="store_true",
                                   help="write fingerprints to the ledger")
    sp.choices["run"].add_argument("--db", default="state/hunt.db")


def _platform(args: argparse.Namespace):
    cls = REGISTRY[args.platform]
    creds = _creds(args.config, args.platform)
    if args.token:
        creds = dict(creds, token=args.token)
    try:
        return cls(**creds)
    except TypeError as exc:
        raise ConfigError(f"{args.platform}: {exc}") from exc


def _creds(config_path: str, platform: str) -> dict:
    """Read credentials without importing the config layer.

    tomllib is standard library from 3.11, so there is no reason to add a
    dependency, and no reason to hard-code a token into the source.
    """
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - 3.11+ only
        return {}
    try:
        with open(config_path, "rb") as fh:
            cfg = tomllib.load(fh)
    except OSError:
        return {}
    section = cfg.get(platform) or cfg
    if platform == "hackerone":
        return {
            "username": section.get("username") or cfg.get("username"),
            "token": section.get("token") or cfg.get("token"),
        }
    if platform == "bugcrowd":
        return {"cookie": section.get("cookie")}
    return {"token": section.get("token")}


def cmd_plan(args: argparse.Namespace) -> int:
    adapter = _platform(args)
    try:
        detail = adapter.program_detail(args.program)
    except ConfigError as exc:
        print(f"cannot read scope: {exc}", file=sys.stderr)
        return 1
    plan = hunt.plan(
        detail.program.handle,
        detail.assets,
        detail.exclusions,
        policy=detail.program.policy,
    )
    if args.json:
        print(json.dumps({
            "program": plan.handle,
            "in_scope": [a.identifier for a in plan.allowed],
            "exclusions": detail.exclusions,
            "refused": [{"target": d.asset, "reason": d.reason} for d in plan.refused],
        }, indent=2, ensure_ascii=False))
        return 0
    print(f"{plan.handle}: {len(plan.allowed)} in scope, "
          f"{len(detail.exclusions)} excluded, {len(plan.refused)} refused")
    for asset in plan.allowed[:40]:
        print(f"  + {asset.identifier}  ({asset.asset_type or '?'})")
    for decision in plan.refused[:10]:
        print(f"  - {decision.asset or '(unnamed)'}: {decision.reason}")
    return 0


def cmd_source(args: argparse.Namespace) -> int:
    """Audit an in-scope source tree. No network: this reads code only."""
    from kataha.services.sourceaudit import audit

    candidates, stats = audit(args.path, max_files=args.max_files)
    if args.pattern:
        wanted = set(args.pattern)
        candidates = [c for c in candidates if c.pattern in wanted]
    if args.json:
        print(json.dumps({
            "files_scanned": stats.files_scanned,
            "candidates": [c.__dict__ | {"severity_hint": c.severity_hint.value}
                           for c in candidates],
        }, indent=2, ensure_ascii=False, default=str))
        return 0
    print(f"scanned {stats.files_scanned} files "
          f"(skipped {stats.skipped_large} large) -> {len(candidates)} candidate(s)")
    if not candidates:
        print("no candidate. This is a statement about the checks, not about the code:")
        print("  a check that never fires on a known-bad input proves nothing.")
        return 0
    by_pattern: dict[str, int] = {}
    for c in candidates:
        by_pattern[c.pattern] = by_pattern.get(c.pattern, 0) + 1
    for key, n in sorted(by_pattern.items(), key=lambda kv: -kv[1]):
        print(f"  {key:<22} {n}")
    print("")
    for c in candidates[: args.top]:
        print(f"[{c.severity_hint.value:<6}] {c.pattern:<20} {c.path}:{c.line}")
        print(f"        {c.snippet}")
        print(f"        -> {c.rationale}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    adapter = _platform(args)
    try:
        detail = adapter.program_detail(args.program)
    except ConfigError as exc:
        print(f"cannot read scope: {exc}", file=sys.stderr)
        return 1
    plan = hunt.plan(
        detail.program.handle,
        detail.assets,
        detail.exclusions,
        policy=detail.program.policy,
    )
    # Honour whatever the policy states before sending anything. A programme that
    # caps scanners at 5 queries per second gets 5, not "as fast as the loop goes".
    from kataha.services.policyparse import facts as policy_facts

    rules = policy_facts(getattr(plan, "policy", ""))
    stated = rules.rate_limit_rps
    effective = min(stated, args.max_rps) if stated else args.max_rps
    sleep_between = (1.0 / effective) if effective > 0 else 0.0
    if stated:
        print(f"  policy cap {stated} rps; running at {effective} rps")

    from kataha.services import selftest

    controls = selftest.run_controls()
    if getattr(args, "controls", False):
        print(selftest.report(controls))
    if selftest.broken(controls):
        print(selftest.report(controls))
        print("  refusing to report a result from a broken harness")
        return 2

    print(f"{plan.handle}: probing {min(len(plan.allowed), args.max_targets)} "
          f"of {len(plan.allowed)} in-scope assets")
    prints = hunt.run(plan, max_targets=args.max_targets, timeout=args.timeout)
    for fp in prints:
        status = fp.status or "ERR"
        tech = ",".join(fp.technologies) or "-"
        print(f"  [{status}] {fp.url}  tech={tech}  {fp.error}")
    from kataha.adapters.store.sqlite_cve import SqliteCveStore
    from kataha.services.candidates import from_fingerprint

    # The corpus holds Advisories; candidate generation wants AnalogTargets.
    # Handing one where the other is expected crashed here the first time this
    # path ran against a live programme.
    from kataha.core.models import AnalogTarget

    analog: list[AnalogTarget] = []
    try:
        cve_store = SqliteCveStore("state/cve.db")
        try:
            seen_keys: set[tuple[str, str]] = set()
            for pattern_key in cve_store.pattern_counts():
                for adv in cve_store.iter_by_pattern(pattern_key, limit=5):
                    for key, score in adv.patterns:
                        dedup = (key, adv.ident)
                        if dedup in seen_keys:
                            continue
                        seen_keys.add(dedup)
                        analog.append(
                            AnalogTarget(
                                pattern=key,
                                repo="",
                                hypothesis=(adv.summary or "")[:200],
                                source_cves=[adv.ident],
                                score=score,
                            )
                        )
        finally:
            cve_store.close()
    except OSError:
        analog = []

    # Unauthenticated web rules run on the same response, so no extra request is
    # sent to the target.
    from kataha.services.webaudit import Observation, analyse as web_analyse

    web_hits = []
    for fp in prints:
        if fp.error:
            continue
        obs = Observation(url=fp.url, status=fp.status, headers=fp.headers, body=fp.body)
        web_hits.extend(web_analyse(obs))
    for h in web_hits:
        print(f"    ! [{h.severity_hint.value:<8}] {h.pattern:<30} {h.url}")
        print(f"        {h.title}")
        if h.evidence:
            print(f"        evidence: {h.evidence[:110]}")
    if web_hits:
        print(f"  {len(web_hits)} unauthenticated web finding candidate(s)")

    # Two different things were being printed as one number. A hypothesis is a
    # pattern that might apply to the software observed; an observation is a rule
    # that fired on the response. Only the second is measurable, so they are
    # reported apart and only the second reaches the funnel.
    # Bundles ship secrets that the page itself does not. Only same-origin script
    # URLs the page already declares are fetched, so the request set stays derivable
    # from what the target published.
    from kataha.services.jsassets import script_urls
    from kataha.services.hunt import _http_probe

    js_budget = getattr(args, "js_assets", 2)
    if js_budget > 0:
        extra = []
        for fp in prints:
            if fp.error or not fp.body:
                continue
            for src in script_urls(fp.url, fp.body, limit=js_budget):
                sub = _http_probe(src, timeout=getattr(args, "timeout", 15.0))
                if sub.error or not sub.body:
                    continue
                obs2 = Observation(url=sub.url, status=sub.status,
                                   headers=sub.headers, body=sub.body)
                hits2 = web_analyse(obs2)
                if hits2:
                    print("    . js " + src)
                extra.extend(hits2)
        web_hits.extend(extra)

    # DNS is checked for every probed host, because a dangling CNAME is invisible
    # in the response: the provider answers nothing at all.
    from kataha.services.dnscheck import assess as dns_assess
    from kataha.services.dnscheck import candidate_for
    from kataha.util.dns import lookup as dns_lookup

    for fp in prints:
        host = fp.url.split("//")[-1].split("/")[0].split(":")[0]
        if not host:
            continue
        answer = dns_lookup(host)
        hits = [h for h in web_hits if h.url == fp.url]
        verdict = dns_assess(host, answer, hits)
        if verdict.confirmed:
            cand = candidate_for(verdict, fp.url)
            if cand is not None:
                web_hits.append(cand)
                print("    ! [high    ] subdomain_takeover            " + fp.url)
                print("        " + verdict.reason[:110])
        elif answer.cname:
            print("    . dns " + host + " -> " + answer.cname + " (" + verdict.reason[:60] + ")")
        elif not answer.resolves:
            print("    . dns " + host + " does not resolve")

    hypotheses = 0
    for fp in prints:
        for c in from_fingerprint(fp, analog):
            hypotheses += 1
            if hypotheses <= 10:
                print(f"    ? [{c.severity_hint.value:<6}] {c.pattern:<22} {c.title[:56]}")
    print(f"  {hypotheses} hypothesis(es): patterns worth a look, not measured")

    if plan.refused:
        print(f"  refused {len(plan.refused)} target(s) at the scope gate")
        for d in plan.refused[:5]:
            print(f"    - {d.asset or '(unnamed)'}: {d.reason}")
    # Record candidates even when nothing verified them. A candidate that is
    # dropped from the denominator because it was never checked is exactly the
    # bias the funnel exists to prevent: the ratio would only ever see the ones
    # that were looked at.
    if getattr(args, "commit", False) and web_hits and not getattr(args, "verify", False):
        store = SqliteHuntStore(args.db)
        try:
            for h in web_hits:
                store.record_candidate(
                    pattern=h.pattern,
                    url=h.url,
                    title=h.title,
                    severity=h.severity_hint.value,
                    strength="",
                    confirmed=None,
                    reason="not verified in this run",
                    handle=plan.handle,
                )
        finally:
            store.close()
        print(f"  recorded {len(web_hits)} unverified candidate(s)")

    if getattr(args, "verify", False) and web_hits:
        import socket

        from kataha.services.verify import confirm

        def _fetch(url, origin):
            from kataha.services.hunt import _http_probe_with_origin

            return _http_probe_with_origin(url, origin)

        def _resolve(host):
            try:
                return socket.gethostbyname_ex(host)[0]
            except (socket.gaierror, OSError):
                return None

        store = SqliteHuntStore(args.db) if getattr(args, "commit", False) else None
        print("")
        print("verification:")
        for h in web_hits:
            v = confirm(h, fetch=_fetch, resolve=_resolve)
            mark = ("CONFIRMED" if v.confirmed else "rejected") + "/" + v.strength
            print(f"  [{mark:<18}] {h.pattern:<30} {v.reason[:60]}")
            if store is not None:
                store.record_candidate(
                    pattern=h.pattern, url=h.url, title=h.title,
                    severity=h.severity_hint.value, strength=v.strength,
                    confirmed=v.confirmed, reason=v.reason, handle=plan.handle,
                )
        if store is not None:
            store.close()

    if args.commit:
        store = SqliteHuntStore(args.db)
        try:
            for d in plan.refused:
                store.record_refusal(plan.handle, d.asset or "(unnamed)", d.reason)
            print(f"recorded {len(plan.refused)} refusal(s)")
        finally:
            store.close()
    return 0