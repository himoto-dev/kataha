"""kataha surface -- measure what each platform exposes before touching it."""

from __future__ import annotations

import argparse
import json

from kataha.cli._platform import build_platform
from kataha.core.errors import AdapterError, ConfigError
import time

from kataha.services.disclosure import PROFILES
from kataha.services.disclosure import inspect as inspect_disclosure
from kataha.services.disclosure import scan_source_maps, summarise as summarise_disclosure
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

    d = pp.add_parser("disclosure", help="check conventional files and source maps")
    d.add_argument("--platforms", nargs="+", default=list(PLATFORMS))
    d.add_argument("--limit", type=int, default=8,
                   help="programmes to open per platform")
    d.add_argument("--max-hosts", type=int, default=20)
    d.add_argument("--delay", type=float, default=0.7)
    d.add_argument("--profile", choices=("productive", "full"), default="full")
    d.add_argument("--config", default="config.toml")
    d.add_argument("--json", action="store_true")
    d.add_argument("--fresh", action="store_true",
                   help="re-probe paths that are already on record")
    d.add_argument("--store", default="state/probes.db")
    d.add_argument("--scan-maps", action="store_true",
                   help="fetch each source map and look for credentials")
    d.add_argument("--offset", type=int, default=0,
                   help="skip this many programmes, to walk the list")
    d.set_defaults(func=cmd_disclosure)

    m = pp.add_parser("maps", help="scan source maps already on record for credentials")
    m.add_argument("--store", default="state/probes.db")
    m.add_argument("--limit", type=int, default=20)
    m.add_argument("--max-bytes", type=int, default=40_000_000)
    m.add_argument("--json", action="store_true")
    m.set_defaults(func=cmd_maps)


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

def cmd_disclosure(args: argparse.Namespace) -> int:
    """Look for configuration files and source maps, host by host."""
    from kataha.services.policyparse import (
        facts,
        prohibited_automation_reason,
        required_user_agent,
    )

    from kataha.adapters.store.sqlite_probe import SqliteProbeStore

    probe_store = SqliteProbeStore(args.store)

    hosts: dict[str, dict] = {}
    platform_failures: list[str] = []
    for name in args.platforms:
        try:
            platform = build_platform(name, config=args.config)
        except (ConfigError, AdapterError) as exc:
            print(f"{name}: {exc}")
            continue
        # The cursor is the default offset. An explicit --offset overrides it for a
        # one-off look backwards without disturbing the walk.
        start = args.offset if args.offset else probe_store.cursor(name)
        try:
            collected = collect(platform, limit=args.limit, offset=start)
        except AdapterError as exc:
            # A platform that cannot list is not a platform with nothing in it.
            print(f"{name}: listing failed -> {str(exc)[:90]}")
            platform_failures.append(name + ": " + str(exc)[:120])
            continue
        probe_store.set_cursor(name, start + args.limit)
        for item in collected:
            if item.identifier in hosts:
                continue
            hosts[item.identifier] = {
                "platform": name,
                "program": item.program,
                "policy": item.policy,
            }
            if len(hosts) >= args.max_hosts:
                break
        if len(hosts) >= args.max_hosts:
            break

    results = []
    secret_findings = []
    skipped = 0
    for host, meta in hosts.items():
        if not facts(meta["policy"]).allowed:
            probe_store.record_refusal(host, prohibited_automation_reason(meta["policy"]))
            skipped += 1
            continue
        # A recorded answer is only stale when it changes, so by default the sweep
        # asks only what it has never asked. --fresh re-probes everything.
        pending = [p for p in PROFILES[args.profile]
                   if args.fresh or not probe_store.seen(host, p)]
        if not pending:
            continue
        result = inspect_disclosure(
            host, paths=pending, delay=args.delay,
            user_agent=required_user_agent(meta["policy"]),
        )
        # Whose host this is travels with the answer. Without it the row cannot be
        # re-probed later, because there is no way to establish that probing it is
        # authorised -- which is how booking.mjrtheatres.com became 84 unusable
        # paths in a store that had forgotten where they came from.
        for hit in result.hits:
            probe_store.record(host, hit.path, hit.status, hit.bytes_read, hit.kind, True,
                               hit.snippet, platform=meta["platform"],
                               programme=meta["program"])
        if args.scan_maps:
            for candidate in scan_source_maps(result.hits,
                                              user_agent=required_user_agent(meta["policy"])):
                secret_findings.append((host, candidate))
        for path in result.rejected:
            probe_store.record(host, path, None, 0, "rejected", False,
                               platform=meta["platform"], programme=meta["program"])
        for path in pending:
            if path not in [h.path for h in result.hits] and path not in result.rejected:
                probe_store.record(host, path, None, 0, "absent", False,
                                   platform=meta["platform"], programme=meta["program"])
        probe_store.commit()
        results.append(result)
        mark = "HIT " if result.found else "    "
        print(f"{mark}{host[:46]:<48} {meta['program'][:22]:<24} checked={result.checked}")
        for hit in result.hits:
            print(f"      {hit.kind:<18} {hit.path[:38]:<40} {hit.status} "
                  f"{hit.bytes_read:>6}B {hit.severity:<7}")
            if hit.kind != "meta":
                print(f"          {hit.snippet[:110]}")

    data = summarise_disclosure(results)
    probe_store.commit()
    store_counts = probe_store.counts()
    probe_store.close()
    print("")
    print(f"hosts {data['hosts']}  checks {data['checked']}  "
          f"with hits {data['hosts_with_hits']}  hits {data['hits']}")
    print(f"kinds {data['kinds']}")
    if skipped:
        print(f"skipped by policy: {skipped}")
    for failure in platform_failures:
        print(f"platform unavailable: {failure}")
    print(f"on record: {store_counts['paths']} paths across {store_counts['hosts']} hosts, "
          f"{store_counts['interesting']} interesting ({store_counts['hit_rate']}%)")
    print(f"refused by policy: {store_counts['refused']} hosts")
    if secret_findings:
        print("")
        app = [(h, c) for h, c in secret_findings if not c.is_vendor]
        print(f"credential candidates in source maps: {len(secret_findings)} "
              f"({len(app)} outside vendor code)")
        for host, candidate in app[:20]:
            print(f"  APP {host[:36]:<38} {candidate.key:<32} len={candidate.length} "
                  f"prefix={candidate.prefix}")
        for host, candidate in secret_findings:
            if candidate.is_vendor:
                print(f"  ven {host[:36]:<38} {candidate.key:<32} len={candidate.length}")
    if args.json:
        import json as _json

        print(_json.dumps(
            [{"host": r.host, "checked": r.checked,
              "hits": [h.__dict__ for h in r.hits]} for r in results],
            ensure_ascii=False, indent=2,
        ))
    return 0

def cmd_maps(args: argparse.Namespace) -> int:
    """Fetch only the source maps the sweep already found, and look inside them.

    Fetching a map costs tens of megabytes. Doing that during a sweep means every
    host pays it whether or not it has a map, so the two steps are separate: the
    sweep records where the maps are, and this command spends the bytes on those.
    """
    from kataha.adapters.store.sqlite_probe import SqliteProbeStore
    from kataha.services.disclosure import Hit, scan_source_maps
    from kataha.services.secretscan import summarise as summarise_secrets

    probe_store = SqliteProbeStore(args.store)
    rows = [r for r in probe_store.hits() if r["kind"] == "source_map"][: args.limit]
    if not rows:
        print("no source maps on record; run surface disclosure --scan-maps or wait for a sweep")
        probe_store.close()
        return 0

    print(f"source maps on record: {len(rows)}")
    candidates = []
    for row in rows:
        hit = Hit(host=row["host"], path=row["path"], kind="source_map",
                  status=row["status"], bytes_read=row["bytes_read"], severity="low")
        found = scan_source_maps([hit], max_bytes=args.max_bytes)
        app = [c for c in found if not c.is_vendor]
        print(f"  {row['host'][:36]:<38} {row['path'][-34:]:<36} "
              f"{len(found):>3} candidates ({len(app)} in app code)")
        for candidate in app:
            print(f"      APP {candidate.key:<34} len={candidate.length} "
                  f"prefix={candidate.prefix}")
        candidates.extend(found)

    data = summarise_secrets(candidates)
    if args.json:
        import json as _json

        print(_json.dumps(
            [{"source": c.source, "key": c.key, "length": c.length,
              "prefix": c.prefix, "vendor": c.is_vendor} for c in candidates],
            ensure_ascii=False, indent=2,
        ))
    print("")
    print(f"candidates {data['candidates']}  in app code {data['in_app']}  "
          f"vendor {data['in_vendor']}")
    probe_store.close()
    return 0
