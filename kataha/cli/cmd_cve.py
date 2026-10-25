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
    stored = 0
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
    stored = 0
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
    verified = [x for x in products if x.verified]
    unverified = [x for x in products if not x.verified]
    print(f"  verified in range  : {len(verified)}")
    print(f"  registry silent    : {len(unverified)}")
    print("")
    products = verified + unverified
    seen: set[tuple[str, str]] = set()
    shown = 0
    for p in products:
        key = (p.ecosystem, p.package)
        if key in seen:
            continue
        seen.add(key)
        note = p.latest_note or "unverified"
        latest = p.latest or "-"
        if not p.verified:
            flag = "unverified"
        elif p.backport_gap:
            flag = "backport gap"
        else:
            flag = "no patched release, latest in range"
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
    stored = 0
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


def _versions(ecosystem: str, package: str) -> list[str]:
    """Published versions of one package, or empty when the registry cannot say."""
    import json
    import urllib.error
    import urllib.parse
    import urllib.request

    ua = {"User-Agent": "kataha/0.1 (+advisory verification)"}
    try:
        if ecosystem == "npm":
            url = "https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@")
            req = urllib.request.Request(url, headers=ua)
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            return list((data.get("versions") or {}).keys())
        if ecosystem == "pip":
            url = "https://pypi.org/pypi/" + urllib.parse.quote(package) + "/json"
            req = urllib.request.Request(url, headers=ua)
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            return list((data.get("releases") or {}).keys())
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return []
    return []


def cmd_artifact(args: argparse.Namespace) -> int:
    """Check first-patched claims against the published packages, no clone needed."""
    from pathlib import Path as _Path

    from kataha.adapters.forge.github import GitHubForge
    from kataha.services.artifact import (
        added_identifiers,
        added_snippets,
        changed_paths,
        is_removal_style,
        path_suffixes,
        removed_snippets,
    )
    from kataha.adapters.registry.json_registry import JsonRegistry
    from kataha.services.artifactdiff import compare, previous_version

    store = SqliteCveStore(args.db)
    stored = 0
    try:
        advisories = list(store.iter_all(limit=args.limit))
    finally:
        store.close()

    forge = GitHubForge(offline=getattr(args, "offline", False))
    registry = JsonRegistry(offline=getattr(args, "offline", False))
    workdir = _Path(args.cache)
    counts: dict[str, int] = {}
    checked = 0
    for advisory in advisories:
        if not advisory.fix_commits or not advisory.products:
            continue
        patched = [p for p in advisory.products
                   if isinstance(p, dict) and p.get("first_patched")]
        if not patched:
            continue
        product = patched[0]
        eco = (product.get("vendor") or "").lower()
        if eco not in args.ecosystems:
            continue
        try:
            patch = forge.commit_patch(advisory.fix_commits[0].repo, advisory.fix_commits[0].sha)
        except Exception:
            counts["patch_unavailable"] = counts.get("patch_unavailable", 0) + 1
            continue
        needles = added_identifiers(patch) + added_snippets(patch)
        # Deletion-style fixes carry no added line worth searching for, so the
        # removed lines are the evidence instead.
        # Always extracted: a substitution needs its removed half to prove the
        # diff and the artifact describe the same code.
        removed = removed_snippets(patch)
        suffixes = path_suffixes(changed_paths(patch))
        if not needles:
            counts["no_needles"] = counts.get("no_needles", 0) + 1
            continue
        version = str(product.get("first_patched"))
        prev = previous_version(registry.versions(eco, str(product.get("product") or "")), version)
        if not prev:
            counts["no_previous"] = counts.get("no_previous", 0) + 1
            continue
        result = compare(
            eco, str(product.get("product") or ""), version, prev, needles, workdir,
            paths=suffixes, removed=removed,
        )
        counts[result.verdict] = counts.get(result.verdict, 0) + 1
        if result.verdict in ("missing", "regressed"):
            print(f"  !! [{result.verdict}] {advisory.ident} {result.package} {prev} -> {version}")
            print(f"      needles={needles[:3]}")
        checked += 1
        if args.max and checked >= args.max:
            break

    print("")
    print("artifact comparisons:", checked)
    for key in sorted(counts):
        print(f"  {key:<18} {counts[key]}")
    return 0


def add_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("cve", help="advisory corpus: ingest, inspect, analog")
    sp = p.add_subparsers(dest="cve_cmd", required=True)

    pi = sp.add_parser("ingest", help="pull advisories and classify them")
    pi.add_argument("--source", choices=["nvd", "ghsa", "osv"], default="nvd")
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

    pa2 = sp.add_parser("artifact", help="check first-patched claims against published packages")
    pa2.add_argument("--db", default="state/cve.db")
    pa2.add_argument("--limit", type=int, default=2000)
    pa2.add_argument("--max", type=int, default=40)
    pa2.add_argument("--cache", default="runs/targets/artifacts")
    pa2.add_argument("--ecosystems", nargs="+", default=["npm", "pip"])
    pa2.add_argument("--offline", action="store_true",
                     help="use only patches already in the cache")
    pa2.set_defaults(func=cmd_artifact)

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
    stored = 0
    try:
        if args.source == "osv":
            from kataha.adapters.feeds.osv import OsvFeed

            feed = OsvFeed()
            blob = feed.fetch_archive(args.ecosystem or "pypi")
            for adv in feed.iter_archive(blob, limit=args.limit):
                store.upsert(adv)
                stored += 1
                if adv.patterns is not None:
                    pass
            print(f"osv: stored={stored}")
            return 0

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
    stored = 0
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
    stored = 0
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
    stored = 0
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
