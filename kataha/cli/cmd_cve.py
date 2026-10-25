"""kataha cve -- advisory corpus commands.

Thin layer: parse arguments, call one service, print the result. No logic lives
here beyond wiring, per ARCHITECTURE.md section 1.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import json
import sys

from kataha.adapters.feeds.ghsa import GhsaFeed
from kataha.adapters.feeds.nvd import NvdFeed
from kataha.adapters.store.sqlite_cve import SqliteCveStore
from kataha.services.analog import build_targets
from kataha.services.triage import ingest


def cmd_range(args: argparse.Namespace) -> int:
    """Measure affected ranges from the repositories, not from advisory prose."""
    from kataha.services.ranges import measure, unreleased_first
    from kataha.util.git import Repo

    store = SqliteCveStore(args.db)
    try:
        advisories = list(store.iter_all(limit=args.limit))
    finally:
        store.close()
    if not advisories:
        print("no advisories in the corpus; run: kataha cve ingest")
        return 1

    key = args.repo_key or (args.repo.replace(chr(92), "/").rstrip("/").split("/")[-1] if args.repo else "*")
    repos = {key: Repo(args.repo)} if args.repo else {}
    if args.repo and not Path(args.repo).exists():
        print(f"no such checkout: {args.repo}")
        return 1
    findings, stats = measure(advisories, repos)

    print(f"advisories            : {stats.advisories}")
    print(f"naming a fix commit   : {stats.with_fix_commit}")
    print(f"measured against a repo: {stats.checked}")
    print(f"  fix on no release tag : {stats.unreleased}")
    print(f"  fix on a release tag  : {stats.released}")
    print(f"  no local checkout     : {stats.unreadable}")
    print(f"  could not be answered : {stats.unknown}")
    if not findings:
        print("")
        print("nothing measured. A range needs a local checkout of the fixed repository:")
        print("  kataha cve range --repo runs/targets/PROJECT --limit 200")
        return 0
    print("")
    for f in unreleased_first(findings)[: args.top]:
        if f.unknown:
            state = "UNKNOWN"
        elif f.unreleased:
            state = "UNRELEASED"
        else:
            state = f"fixed in {f.fixed_in}"
        print(f"  {f.advisory_id:<20} {state:<22} {f.fix_commit}")
        print(f"      {f.evidence[:100]}")
    return 0


def cmd_unfixed(args: argparse.Namespace) -> int:
    """Products with an affected range and no patched release at all."""
    from kataha.services.versions import collect

    store = SqliteCveStore(args.db)
    try:
        advisories = list(store.iter_all(limit=args.limit))
    finally:
        store.close()

    products = collect(advisories)
    raw = len(products)
    if not args.no_confirm:
        from kataha.adapters.registry.json_registry import JsonRegistry
        from kataha.services.versions import confirm_with_registry

        products = confirm_with_registry(products, JsonRegistry())
    print(f"advisories scanned     : {len(advisories)}")
    print(f"unfixed product entries: {raw}")
    print(f"after registry check   : {len(products)}")
    if not products:
        print("")
        if raw:
            print(f"all {raw} candidate(s) were withdrawn by the registry check: the")
            print("current release sits outside the vulnerable range, so the package")
            print("is patched in practice whatever the advisory bookkeeping says.")
        else:
            print("no product carries both a range and a missing patched version.")
            print("This reads first_patched_version, which the ghsa feed populates;")
            print("ingesting from nvd alone leaves that field empty.")
        return 0
    print("")
    seen: set[tuple[str, str]] = set()
    shown = 0
    for p in products:
        key = (p.ecosystem, p.package)
        if key in seen:
            continue
        seen.add(key)
        note = p.latest_note or "unverified"
        latest = p.latest or "-"
        flag = "backport gap" if p.backport_gap else "no patched release"
        print(f"  [{p.severity:<8}] {p.ecosystem:<9} {p.package:<26} {p.range_text[:30]:<32} {p.advisory_id}")
        print(f"      {flag}; latest={latest}; {note[:70]}")
        shown += 1
        if shown >= args.top:
            break
    return 0


def cmd_claims(args: argparse.Namespace) -> int:
    """Check that each advisory's named fix version really contains the fix."""
    from kataha.services.claimcheck import check
    from kataha.util.git import Repo

    store = SqliteCveStore(args.db)
    try:
        advisories = list(store.iter_all(limit=args.limit))
    finally:
        store.close()

    repos: dict[str, Repo] = {}
    for name in args.repo or []:
        key, _, path = name.partition("=")
        if not path:
            print(f"--repo wants owner/name=path, got {name!r}")
            return 1
        if not Path(path).exists():
            print(f"no such checkout: {path}")
            return 1
        repos[key] = Repo(path)

    checked = 0
    discrepancies = 0
    for advisory in advisories:
        if not advisory.fix_commits:
            continue
        patched = [p for p in (advisory.products or [])
                   if isinstance(p, dict) and p.get("first_patched")]
        if not patched:
            continue
        name = advisory.fix_commits[0].repo
        repo = repos.get(name)
        if repo is None:
            continue
        result = check(advisory, repo, str(patched[0].get("first_patched")))
        if result is None:
            continue
        checked += 1
        if result.verdict == "in_tag":
            continue
        if result.is_discrepancy:
            discrepancies += 1
        print(f"  [{result.verdict:<12}] {result.advisory_id}  claimed={result.claimed_version}")
        print(f"      {result.detail[:100]}")

    print("")
    print(f"claims checked : {checked}")
    print(f"discrepancies  : {discrepancies}")
    if not checked:
        print("")
        print("nothing checked. Supply a checkout per repository:")
        print("  kataha cve claims --repo owner/name=runs/targets/name")
    return 0


def add_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("cve", help="advisory corpus: ingest, inspect, analog")
    sp = p.add_subparsers(dest="cve_cmd", required=True)

    pi = sp.add_parser("ingest", help="pull advisories and classify them")
    pi.add_argument("--source", choices=["nvd", "ghsa"], default="nvd")
    pi.add_argument("--keyword")
    pi.add_argument("--cpe")
    pi.add_argument("--ecosystem")
    pi.add_argument("--severity")
    pi.add_argument("--limit", type=int, default=200)
    pi.add_argument("--db", default="state/cve.db")
    pi.add_argument("--offline", action="store_true")
    pi.add_argument("--verbose", action="store_true")
    pi.set_defaults(func=cmd_ingest)

    ps = sp.add_parser("show", help="show one advisory")
    ps.add_argument("ident")
    ps.add_argument("--db", default="state/cve.db")
    ps.set_defaults(func=cmd_show)

    pp = sp.add_parser("patterns", help="corpus pattern census")
    pp.add_argument("--db", default="state/cve.db")
    pp.set_defaults(func=cmd_patterns)

    pc = sp.add_parser("claims", help="check that the named fix version contains the fix")
    pc.add_argument("--repo", action="append", help="owner/name=path, repeatable")
    pc.add_argument("--db", default="state/cve.db")
    pc.add_argument("--limit", type=int, default=1000)
    pc.set_defaults(func=cmd_claims)

    pu = sp.add_parser("unfixed", help="products with no patched release")
    pu.add_argument("--db", default="state/cve.db")
    pu.add_argument("--limit", type=int, default=500)
    pu.add_argument("--top", type=int, default=25)
    pu.add_argument("--no-confirm", action="store_true", help="skip the registry lookup")
    pu.set_defaults(func=cmd_unfixed)

    pr = sp.add_parser("range", help="measure affected ranges from repositories")
    pr.add_argument("--repo", help="local checkout of the fixed project")
    pr.add_argument("--repo-key", help="which advisory id this repo answers")
    pr.add_argument("--db", default="state/cve.db")
    pr.add_argument("--limit", type=int, default=200)
    pr.add_argument("--top", type=int, default=15)
    pr.set_defaults(func=cmd_range)

    pa = sp.add_parser("analog", help="generate analog targets for a repo")
    pa.add_argument("--repo", required=True, help="owner/name")
    pa.add_argument("--pattern", action="append", help="limit to these patterns")
    pa.add_argument("--db", default="state/cve.db")
    pa.add_argument("--min-score", type=float, default=1.0)
    pa.add_argument("--json", action="store_true")
    pa.set_defaults(func=cmd_analog)


def cmd_ingest(args: argparse.Namespace) -> int:
    store = SqliteCveStore(args.db)
    try:
        if args.source == "nvd":
            feed = NvdFeed()
            stream = feed.iter_advisories(
                keyword=args.keyword,
                cpe=args.cpe,
                limit=args.limit,
                offline=args.offline,
            )
        else:
            feed = GhsaFeed()
            stream = feed.iter_advisories(
                keyword=args.keyword,
                limit=args.limit,
                offline=args.offline,
                ecosystem=args.ecosystem,
                severity=args.severity,
            )
        stats = ingest(stream, store, verbose=args.verbose)
        print(f"{args.source}: {stats.summary()}")
        return 0
    finally:
        store.close()


def cmd_show(args: argparse.Namespace) -> int:
    store = SqliteCveStore(args.db)
    try:
        adv = store.get(args.ident)
        if adv is None:
            print("not found: " + args.ident, file=sys.stderr)
            return 1
        print(f"{adv.ident}  [{adv.source}]  {adv.severity.value}  cvss={adv.cvss}")
        print("cwes: " + (", ".join(adv.cwes) or "-"))
        rendered = ", ".join(k + ":" + str(s) for k, s in adv.patterns)
        print("patterns: " + (rendered or "-"))
        print("summary: " + adv.summary)
        for c in adv.fix_commits:
            print(f"fix: {c.repo}@{c.sha} tagged={c.tagged}")
        return 0
    finally:
        store.close()


def cmd_patterns(args: argparse.Namespace) -> int:
    store = SqliteCveStore(args.db)
    try:
        counts = store.pattern_counts()
        if not counts:
            print("corpus empty -- run: kataha cve ingest --keyword <term>")
            return 0
        width = max(len(k) for k in counts)
        for key, n in counts.items():
            print(f"{key:<{width}}  {n}")
        return 0
    finally:
        store.close()


def cmd_analog(args: argparse.Namespace) -> int:
    store = SqliteCveStore(args.db)
    try:
        patterns = args.pattern or list(store.pattern_counts())
        corpus = []
        for key in patterns:
            corpus.extend(store.iter_by_pattern(key))
        if not corpus:
            print("corpus empty -- ingest advisories first", file=sys.stderr)
            return 1
        targets, stats = build_targets(corpus, args.repo, min_score=args.min_score)
        if args.json:
            print(json.dumps([t.__dict__ for t in targets], indent=2, ensure_ascii=False))
            return 0
        print(f"{stats.advisories_scanned} advisories -> {stats.targets_created} targets")
        for t in targets[:25]:
            loc = t.path or "(repo-wide)"
            print("")
            print(f"[{t.score:5.2f}] {t.pattern}  {loc}")
            print("  " + t.hypothesis)
            print("  from: " + ", ".join(t.source_cves[:4]))
        for t in targets:
            store.add_target(t)
        return 0
    finally:
        store.close()
