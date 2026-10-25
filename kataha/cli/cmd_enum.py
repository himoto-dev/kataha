"""Enumeration command: passive host discovery, then the takeover question.

Enumeration is a request to crt.sh, not to the target, so it is safe to run before
any decision about probing. The only requests that leave for a target are the ones
made when a CNAME already points at a claimable provider, and even then only to
read one page.
"""

from __future__ import annotations

import argparse
import json
import os

from kataha.adapters.platforms import build as build_platform
from kataha.adapters.recon.crtsh import CrtSh
from kataha.core.errors import AdapterError, ConfigError
from kataha.core.policy import Scope
from kataha.services.dnscheck import provider_of
from kataha.services.subdomains import collect
from kataha.util.dns import lookup


def cmd_enum(args: argparse.Namespace) -> int:
    kwargs = {}
    if args.platform == "hackerone":
        import tomllib

        try:
            cfg = tomllib.load(open(args.config, "rb"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            print(f"cannot read {args.config}: {exc}")
            return 1
        kwargs = {
            "username": cfg.get("username", ""),
            "token": cfg.get("token", ""),
        }
        if args.base_url:
            kwargs["base_url"] = args.base_url
    platform = build_platform(args.platform, **kwargs)
    try:
        detail = platform.program_detail(args.program)
    except (AdapterError, ConfigError) as exc:
        print(f"{args.platform}/{args.program}: {exc}")
        return 1

    scope = Scope()
    for asset in detail.assets:
        scope.add_asset(asset.identifier, asset.asset_type or "url")
    for asset in detail.assets:
        if asset.asset_type and "exclusion" in asset.asset_type.lower():
            scope.add_exclusion(asset.identifier)

    apexes = sorted({a for a in (apex_of(x) for x in detail.assets) if a})[: args.max_apexes]
    if not apexes:
        print("no apex could be derived from the declared assets")
        return 1

    os.makedirs("state/ct", exist_ok=True)
    feed = CrtSh()
    total_kept = 0
    claimable: list[tuple[str, str, str, bool]] = []

    print(f"{args.program}: {len(apexes)} apex(es)")
    for apex in apexes:
        cache = f"state/ct/{apex}.json"
        payload = None
        if os.path.exists(cache):
            try:
                payload = json.load(open(cache, encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                payload = None
        if payload is None:
            try:
                payload = feed.lookup(apex)
            except AdapterError as exc:
                print(f"  {apex:<26} CT unavailable ({exc})")
                continue
            try:
                json.dump(payload, open(cache, "w", encoding="utf-8"))
            except OSError:
                pass

        result = collect(apex, payload)
        kept = [h for h in result.in_scope if scope.allows(h).allowed]
        total_kept += len(kept)
        for host in kept:
            answer = lookup(host)
            provider = provider_of(answer.cname) if answer.cname else None
            if provider:
                claimable.append((host, answer.cname, provider, answer.resolves))
        print(
            f"  {apex:<26} names={result.seen:<5} scoped={len(kept):<5} "
            f"out_of_scope={result.dropped_out_of_scope:<5} claimable={len(claimable)}"
        )

    print("")
    print(f"hosts in scope: {total_kept}")
    print(f"claimable CNAMEs: {len(claimable)}")
    for host, cname, provider, resolves in claimable[: args.max_show]:
        state = "resolves" if resolves else "DOES NOT RESOLVE"
        print(f"  {host:<34} -> {cname:<38} {provider:<12} {state}")
    if claimable:
        print("")
        print("a claimable CNAME alone is not a takeover; the provider must also")
        print("serve its unclaimed-resource page. Confirm before reporting.")
    return 0


def apex_of(asset) -> str:
    """The registrable-ish apex an asset implies, or empty."""
    ident = (asset.identifier or "").lower().strip()
    kind = (asset.asset_type or "").lower()
    if "exclusion" in kind:
        return ""
    if kind not in ("wildcard", "url", "website", "domain"):
        return ""
    host = ident.replace("https://", "").replace("http://", "").split("/")[0]
    if host.startswith("*."):
        host = host[2:]
    if host.startswith("*") or "." not in host:
        return ""
    return ".".join(host.split(".")[-2:])



def add_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("enum", help="passive host enumeration and takeover assessment")
    p.add_argument("--platform", default="hackerone", help="platform adapter")
    p.add_argument("--program", required=True, help="programme handle")
    p.add_argument("--config", default="config.toml")
    p.add_argument("--base-url", default="")
    p.add_argument("--max-apexes", type=int, default=4)
    p.add_argument("--max-show", type=int, default=20)
    p.set_defaults(func=cmd_enum)
