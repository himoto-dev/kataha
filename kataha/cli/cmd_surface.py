"""kataha surface -- measure what each platform exposes before touching it."""

from __future__ import annotations

import argparse
import json

from kataha.cli._platform import build_platform
from kataha.core.errors import AdapterError, ConfigError
from kataha.services.surface import measure, report

PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack")


def add_parser(sub) -> None:
    p = sub.add_parser("surface", help="measure the scannable surface per platform")
    pp = p.add_subparsers(dest="surface_command", required=True)

    m = pp.add_parser("measure", help="count programmes, assets and exclusions")
    m.add_argument("--platforms", nargs="+", default=list(PLATFORMS))
    m.add_argument("--limit", type=int, default=40,
                   help="programmes to open per platform")
    m.add_argument("--config", default="config.toml")
    m.add_argument("--json", action="store_true", help="emit the raw report")
    m.set_defaults(func=cmd_measure)


def cmd_measure(args: argparse.Namespace) -> int:
    surfaces = []
    for name in args.platforms:
        try:
            platform = build_platform(name, config=args.config)
        except (ConfigError, AdapterError) as exc:
            print(f"{name}: {exc}")
            continue
        surfaces.append(measure(platform, limit=args.limit))
    data = report(surfaces)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0

    print(f"{'platform':<12} {'prog':>6} {'pay':>6} {'detail':>7} "
          f"{'assets':>7} {'probe':>6} {'dead':>6} {'excl':>6}")
    print("-" * 66)
    for row in data["platforms"]:
        print(f"{row['platform']:<12} {row['programs']:>6} {row['paying']:>6} "
              f"{row['detail_ok']:>7} {row['assets']:>7} {row['probeable']:>6} "
              f"{row['unreachable']:>6} {row['exclusions']:>6}")
        if row["errors"]:
            print(f"{'':<12} notes: {row['errors']}")
    t = data["total"]
    print("-" * 66)
    print(f"{'total':<12} {t['programs']:>6} {t['paying']:>6} {t['detail_ok']:>7} "
          f"{t['assets']:>7} {t['probeable']:>6} {t['unreachable']:>6} {t['exclusions']:>6}")
    print("")
    print(f"probeable by the HTTP/DNS engine: {t['probeable']} "
          f"of {t['assets']} assets ({_pct(t['probeable'], t['assets'])})")
    return 0


def _pct(part: int, whole: int) -> str:
    if not whole:
        return "0%"
    return str(round(100.0 * part / whole)) + "%"
