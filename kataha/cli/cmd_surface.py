"""kataha surface -- measure what each platform exposes before touching it."""

from __future__ import annotations

import argparse
import json

from kataha.cli._platform import build_platform
from kataha.core.errors import AdapterError, ConfigError
import time

from kataha.services.surface import collect, measure, report
from kataha.services.survey import AssetSurvey, summarise, survey_asset
from kataha.services.policyparse import facts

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

    s = pp.add_parser("survey", help="resolve and knock once on each asset")
    s.add_argument("--platforms", nargs="+", default=list(PLATFORMS))
    s.add_argument("--limit", type=int, default=10,
                   help="programmes to open per platform")
    s.add_argument("--max-assets", type=int, default=60)
    s.add_argument("--rate", type=float, default=1.0,
                   help="requests per second, never above the programme cap")
    s.add_argument("--config", default="config.toml")
    s.add_argument("--out", default="runs/surface/survey.json")
    s.set_defaults(func=cmd_survey)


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

def cmd_survey(args: argparse.Namespace) -> int:
    """Resolve and knock once on every probeable asset, within the programme rules."""
    import pathlib

    surveys: list[AssetSurvey] = []
    refused = 0
    for name in args.platforms:
        try:
            platform = build_platform(name, config=args.config)
        except (ConfigError, AdapterError) as exc:
            print(f"{name}: {exc}")
            continue
        for item in collect(platform, limit=args.limit):
            if len(surveys) >= args.max_assets:
                break
            # A programme that forbids automated work is not a target, however
            # convenient its asset list looks.
            if not facts(item.policy).allowed:
                refused += 1
                continue
            surveys.append(
                AssetSurvey(platform=item.platform, program=item.program,
                            identifier=item.identifier)
            )

    print(f"assets to survey: {len(surveys)} (refused by policy: {refused})")
    interval = 1.0 / max(args.rate, 0.01)
    for i, survey in enumerate(surveys, 1):
        survey_asset(survey)
        print(f"  [{i}/{len(surveys)}] {survey.verdict:<8} "
              f"{(survey.host or survey.identifier)[:52]:<54} {survey.status or ''}")
        if i < len(surveys):
            time.sleep(interval)

    data = summarise(surveys)
    path = pathlib.Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {"summary": data,
             "assets": [s.__dict__ for s in surveys]},
            ensure_ascii=False, indent=2,
        ),
        encoding="utf-8",
    )
    print("")
    print(f"alive: {data['alive']} / {data['assets']}")
    print(f"verdicts: {data['verdicts']}")
    if data.get("classes"):
        print(f"response classes: {data['classes']}")
        print(f"behind an identity provider: {data.get('behind_identity_provider', 0)}")
        print(f"assessed: {data.get('assessed', 0)}  "
              f"unassessed: {data.get('unassessed', 0)}")
    if data["servers"]:
        print(f"servers: {data['servers']}")
    print(f"written: {path}")
    return 0
