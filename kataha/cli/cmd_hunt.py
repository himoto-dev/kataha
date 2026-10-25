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

    sp.choices["run"].add_argument("--max-targets", type=int, default=20)
    sp.choices["run"].add_argument("--timeout", type=float, default=15.0)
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
    plan = hunt.plan(detail.program.handle, detail.assets, detail.exclusions)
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


def cmd_run(args: argparse.Namespace) -> int:
    adapter = _platform(args)
    try:
        detail = adapter.program_detail(args.program)
    except ConfigError as exc:
        print(f"cannot read scope: {exc}", file=sys.stderr)
        return 1
    plan = hunt.plan(detail.program.handle, detail.assets, detail.exclusions)
    print(f"{plan.handle}: probing {min(len(plan.allowed), args.max_targets)} "
          f"of {len(plan.allowed)} in-scope assets")
    prints = hunt.run(plan, max_targets=args.max_targets, timeout=args.timeout)
    for fp in prints:
        status = fp.status or "ERR"
        tech = ",".join(fp.technologies) or "-"
        print(f"  [{status}] {fp.url}  tech={tech}  {fp.error}")
    from kataha.adapters.store.sqlite_cve import SqliteCveStore
    from kataha.services.candidates import from_fingerprint

    analog: list = []
    try:
        cve_store = SqliteCveStore("state/cve.db")
        try:
            for pattern_key in cve_store.pattern_counts():
                analog.extend(list(cve_store.iter_by_pattern(pattern_key, limit=5)))
        finally:
            cve_store.close()
    except OSError:
        analog = []

    total = 0
    for fp in prints:
        candidates = from_fingerprint(fp, analog)
        total += len(candidates)
        for c in candidates:
            print(f"    ~ [{c.severity_hint.value:<6}] {c.pattern:<22} {c.title[:60]}")
    print(f"  {total} candidate(s) -- candidates are not findings until measured")

    if plan.refused:
        print(f"  refused {len(plan.refused)} target(s) at the scope gate")
        for d in plan.refused[:5]:
            print(f"    - {d.asset or '(unnamed)'}: {d.reason}")
    if args.commit:
        store = SqliteHuntStore(args.db)
        try:
            for d in plan.refused:
                store.record_refusal(plan.handle, d.asset or "(unnamed)", d.reason)
            print(f"recorded {len(plan.refused)} refusal(s)")
        finally:
            store.close()
    return 0