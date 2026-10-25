"""kataha store -- the findings ledger.

Thin wiring. Everything interesting is in the adapter; this module only decides
which method to call and how to print the result.
"""

from __future__ import annotations

import argparse
import json
import sys

from kataha.adapters.store.sqlite_hunt import SqliteHuntStore


def add_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("store", help="findings ledger: import, curate, status")
    sp = p.add_subparsers(dest="store_cmd", required=True)

    pi = sp.add_parser("import", help="copy findings from a legacy h1ops.db")
    pi.add_argument("source", help="path to the legacy database")
    pi.add_argument("--db", default="state/hunt.db")
    pi.set_defaults(func=cmd_import)

    pc = sp.add_parser("curate", help="promote a reviewed list to confirmed")
    pc.add_argument("--from", dest="source", default="data/curated.json")
    pc.add_argument("--db", default="state/hunt.db")
    pc.set_defaults(func=cmd_curate)

    ps = sp.add_parser("status", help="ledger counts and precision")
    ps.add_argument("--db", default="state/hunt.db")
    ps.add_argument("--origin", help="legacy | curated | hunt")
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(func=cmd_status)

    pm = sp.add_parser("metrics", help="candidate funnel: what the rules measured")
    pm.add_argument("--db", default="state/hunt.db")
    pm.add_argument("--json", action="store_true")
    pm.set_defaults(func=cmd_metrics)

    pl = sp.add_parser("list", help="list findings")
    pl.add_argument("--status", default="confirmed")
    pl.add_argument("--limit", type=int, default=30)
    pl.add_argument("--db", default="state/hunt.db")
    pl.set_defaults(func=cmd_list)


def cmd_import(args: argparse.Namespace) -> int:
    store = SqliteHuntStore(args.db)
    try:
        stats = store.import_legacy(args.source)
        if stats["missing"]:
            print(f"not found: {args.source}", file=sys.stderr)
            return 1
        print(
            f"read={stats['read']} imported={stats['imported']} "
            f"skipped={stats['skipped']}"
        )
        print("legacy rows land as journal; promote the real ones with: kataha store curate")
        return 0
    finally:
        store.close()


def cmd_curate(args: argparse.Namespace) -> int:
    try:
        with open(args.source, encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read {args.source}: {exc}", file=sys.stderr)
        return 1
    entries = payload.get("findings") if isinstance(payload, dict) else payload
    if not isinstance(entries, list):
        print("curated file must contain a list under 'findings'", file=sys.stderr)
        return 1
    store = SqliteHuntStore(args.db)
    try:
        stats = store.curate(entries)
        print(
            f"curated={stats['curated']} already={stats['already']} "
            f"invalid={stats['invalid']}"
        )
        return 0 if not stats["invalid"] else 1
    finally:
        store.close()


def cmd_status(args: argparse.Namespace) -> int:
    store = SqliteHuntStore(args.db)
    try:
        counts = store.counts()
        prec = store.precision(origin=args.origin)
        if args.json:
            print(json.dumps({"counts": counts, "precision": prec}, indent=2))
            return 0
        print("counts:")
        for key in sorted(counts):
            print(f"  {key:<12} {counts[key]}")
        label = prec["origin"]
        if label == "all":
            # Three different processes mixed together: the ratio
            # describes none of them, and is marked so nobody quotes it.
            label = "all -- NOT a usable figure; use --origin"
        print(f"precision [{label}]:")
        for key in ("confirmed", "rejected", "candidates", "journal", "judged"):
            print(f"  {key:<12} {prec[key]}")
        print(f"  {'ratio':<12} {prec['precision']}")
        if prec["origin"] == "all":
            print("")
            print("note: mixing origins makes this ratio describe neither process.")
            print("      use --origin hunt for the current hunt, or curated for the ledger.")
        return 0
    finally:
        store.close()


def cmd_metrics(args: argparse.Namespace) -> int:
    store = SqliteHuntStore(args.db)
    try:
        f = store.funnel()
        if args.json:
            print(json.dumps(f, indent=2, ensure_ascii=False))
            return 0
        print(f"candidates produced : {f['candidates']}")
        print(f"judged by verification: {f['judged']}")
        print(f"confirmed           : {f['confirmed']}")
        print(f"candidate precision : {f['candidate_precision']}")
        if not f["by_pattern"]:
            print("")
            print("no candidates recorded yet -- run: kataha hunt run --verify --commit")
            return 0
        print("")
        print(f"{'pattern':<32}{'prod':>6}{'conf':>6}{'rej':>6}{'unver':>7}{'indep':>7}")
        for key, row in f["by_pattern"].items():
            print(
                f"{key:<32}{row['produced']:>6}{row['confirmed']:>6}"
                f"{row['rejected']:>6}{row['unverified']:>7}{row['independent']:>7}"
            )
        return 0
    finally:
        store.close()


def cmd_list(args: argparse.Namespace) -> int:
    store = SqliteHuntStore(args.db)
    try:
        rows = list(store.iter_findings(status=args.status, limit=args.limit))
        if not rows:
            print(f"no findings with status={args.status}")
            return 0
        for f in rows:
            print(f"[{f.severity.value:<8}] {f.target:<30} {f.title[:70]}")
        return 0
    finally:
        store.close()