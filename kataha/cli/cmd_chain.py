"""kataha chain -- the chain store, wired so measuring is the default action.

Thin wiring. The gate lives in the store and the ordering lives in the scanner;
this module decides which one to call and how to print the answer.

The commands are ordered the way work actually happens: add a link, measure it,
ask what is next, and only then look at whether a finding may be scored.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from kataha.adapters.store.sqlite_chain import ChainStore
from kataha.core.chain import Chain, Link, LinkState, Role, audit_stored_finding
from kataha.services import scanner

DEFAULT_DB = "state/chain.db"


def add_parser(sub) -> None:
    p = sub.add_parser("chain", help="chains of measured links: add, measure, next, audit")
    sp = p.add_subparsers(dest="chain_cmd", required=True)

    pl = sp.add_parser("link", help="record a link statement (starts unmeasured)")
    pl.add_argument("key", help="stable id, e.g. entry.name-reaches-listing")
    pl.add_argument("statement")
    pl.add_argument("--db", default=DEFAULT_DB)
    pl.set_defaults(func=cmd_link)

    pm = sp.add_parser("measure", help="decide a link; evidence is required")
    pm.add_argument("key")
    pm.add_argument("state", choices=["true", "false"])
    pm.add_argument("--evidence", required=True)
    pm.add_argument("--date", default="")
    pm.add_argument("--db", default=DEFAULT_DB)
    pm.set_defaults(func=cmd_measure)

    pc = sp.add_parser("add", help="attach an existing link to a chain")
    pc.add_argument("finding_id")
    pc.add_argument("link_key")
    pc.add_argument("--role", choices=["entry", "middle", "sink"], required=True)
    pc.add_argument("--title", default="")
    pc.add_argument("--db", default=DEFAULT_DB)
    pc.set_defaults(func=cmd_add)

    pn = sp.add_parser("next", help="what to measure next, most upstream first")
    pn.add_argument("--limit", type=int, default=20)
    pn.add_argument("--db", default=DEFAULT_DB)
    pn.set_defaults(func=cmd_next)

    ps = sp.add_parser("show", help="one chain and its state")
    ps.add_argument("finding_id")
    ps.add_argument("--db", default=DEFAULT_DB)
    ps.set_defaults(func=cmd_show)

    pa = sp.add_parser("audit", help="stored JSON findings that contradict their own not_established")
    pa.add_argument("--findings", default="kataha/knowledge/findings")
    pa.add_argument("--json", action="store_true")
    pa.set_defaults(func=cmd_audit)


def cmd_link(args) -> int:
    with ChainStore(args.db) as store:
        store.put_link(Link(key=args.key, statement=args.statement))
    print(f"unmeasured  {args.key}")
    return 0


def cmd_measure(args) -> int:
    state = LinkState.MEASURED_TRUE if args.state == "true" else LinkState.MEASURED_FALSE
    with ChainStore(args.db) as store:
        try:
            link = scanner.record(store, args.key, state, args.evidence, args.date)
        except KeyError as e:
            print(str(e), file=sys.stderr)
            return 1
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 1
        unblocked = scanner.unblocked_by(store, args.key)
    print(f"{link.state.value:14} {link.key}")
    if unblocked:
        names = ", ".join(unblocked)
        print(f"  unblocks: {names}")
    return 0


def cmd_add(args) -> int:
    with ChainStore(args.db) as store:
        link = store.link(args.link_key)
        if link is None:
            print(f"no link {args.link_key!r}; add it with: chain link", file=sys.stderr)
            return 1
        chain = store.chain(args.finding_id) or Chain(args.finding_id, args.title or args.finding_id)
        chain.add(link, Role(args.role))
        store.put_chain(chain)
        ok, why = chain.scoreable()
    print(f"{args.finding_id}: {len(chain.links)} links, scoreable={ok}")
    if not ok:
        print(f"  {why}")
    return 0


def cmd_next(args) -> int:
    with ChainStore(args.db) as store:
        queue = store.next_measurements(args.limit)
        if not queue:
            print("nothing unmeasured")
            return 0
        for key, statement in queue:
            n = scanner.dependents(store, key)
            print(f"{key:44} unblocks={n}")
            print(f"  {statement}")
    return 0


def cmd_show(args) -> int:
    with ChainStore(args.db) as store:
        chain = store.chain(args.finding_id)
        if chain is None:
            print(f"no chain {args.finding_id!r}", file=sys.stderr)
            return 1
        for cl in chain.links:
            print(f"  [{cl.role.value:6}] {cl.link.state.value:14} {cl.link.key}")
            if cl.link.evidence:
                print(f"           {cl.link.evidence[:120]}")
        ok, why = chain.scoreable()
    print(f"scoreable: {ok}" + (f"  ({why})" if why else ""))
    return 0


def cmd_audit(args) -> int:
    rows = []
    for p in sorted(Path(args.findings).glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if not (d.get("cvss_vector") or "").strip():
            continue
        reasons = audit_stored_finding(d)
        if reasons:
            rows.append({"finding": p.stem, "vector": d["cvss_vector"], "reason": reasons[0]})
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"{len(rows)} scored finding(s) contradict their own not_established")
    for r in rows:
        print(f"  {r['finding']}")
        print(f"    {r['reason'][:140]}")
    return 0
