"""kataha probe -- ask whether specific paths exist on one host.

One baseline request plus one request per named path, paced, with the answer judged
against the site's own catch-all and against the edge's refusal page. The command
takes paths from the caller on purpose: it is a question about named paths, not a
directory search.
"""

from __future__ import annotations

import argparse
import json

from kataha.cli._platform import build_platform
from kataha.core.errors import AdapterError, ConfigError
from kataha.services.pathprobe import probe, summarise


def add_parser(sub) -> None:
    p = sub.add_parser("probe", help="ask whether named paths exist on a host")
    pp = p.add_subparsers(dest="probe_command", required=True)

    paths = pp.add_parser("paths", help="probe a list of paths on one host")
    paths.add_argument("--host", required=True, help="hostname, no scheme")
    paths.add_argument("--paths", nargs="+", required=True)
    paths.add_argument("--rate", type=float, default=1.0, help="requests per second")
    paths.add_argument("--program", help="platform programme handle, to honour its policy")
    paths.add_argument("--platform", default="", help="platform owning --program")
    paths.add_argument("--config", default="config.toml")
    paths.add_argument("--json", action="store_true")
    paths.set_defaults(func=cmd_paths)


def cmd_paths(args: argparse.Namespace) -> int:
    user_agent = None
    if args.program and args.platform:
        try:
            platform = build_platform(args.platform, config=args.config)
            detail = platform.program_detail(args.program)
        except (ConfigError, AdapterError) as exc:
            print(str(exc))
            return 1
        from kataha.services.policyparse import facts, required_user_agent

        policy = detail.program.policy or ""
        if not facts(policy).allowed:
            # Refusing here is the whole point of passing the programme.
            print("programme " + args.program + " does not allow automated requests")
            return 1
        user_agent = required_user_agent(policy)
        # Scope has one tested implementation. A hand-rolled suffix comparison here
        # rejected https://tuleasiakkaaksi.posti.fi because the asset carries a
        # scheme and the host does not -- the gate was wrong, not the target.
        from kataha.core.policy import Scope

        scope = Scope()
        for asset in detail.assets:
            scope.add_asset(asset.identifier, kind=asset.asset_type)
        for exclusion in detail.exclusions:
            scope.add_exclusion(exclusion)
        decision = scope.allows(args.host)
        if not decision.allowed:
            print("host is not in the programme's scope: " + args.host)
            print("  reason: " + str(getattr(decision, "reason", ""))[:100])
            return 1

    delay = 1.0 / max(args.rate, 0.01)
    result = probe(args.host, args.paths, delay=delay, user_agent=user_agent)
    if args.json:
        print(json.dumps(
            {
                "host": result.host,
                "baseline": {"status": result.baseline_status, "bytes": result.baseline_bytes},
                "routes": [r.__dict__ for r in result.routes],
                "error": result.error,
            },
            ensure_ascii=False, indent=2,
        ))
        return 0

    print(f"{result.host}  baseline {result.baseline_status} ({result.baseline_bytes} bytes)")
    for route in result.routes:
        mark = "FOUND" if route.exists else "     "
        print(f"  {mark} {route.path:<28} {str(route.status):<5} "
              f"sim={route.similarity:.2f} {route.reason[:38]}")
        if route.exists and route.snippet:
            print(f"        {route.snippet[:90]}")
    total = summarise([result])
    print("")
    print(f"paths {total['paths']}, found {total['found']}")
    return 0
