"""kataha firmdiff -- compare two builds and locate what moved.

    python -m kataha.cli.main firmdiff compare old.elf new.elf
    python -m kataha.cli.main firmdiff compare old.elf new.elf --patches-only

Reports offsets and evidence. It does not report a verdict: "this changed" is
measurable, "this is a vulnerability" is not.
"""

from __future__ import annotations

import sys

from kataha.services import firmdiff


def _cmd_compare(args) -> int:
    try:
        result = firmdiff.compare(args.before, args.after,
                                  arch=args.arch, thumb=args.thumb,
                                  window=args.window)
    except FileNotFoundError as exc:
        print(f"missing file: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"cannot compare: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    print(f"before {result.before}")
    print(f"after  {result.after}")
    print(f"  sections compared: {result.sections_compared}")
    if result.sections_skipped:
        print(f"  sections only on one side: {', '.join(result.sections_skipped)}")
    print()

    if result.identical:
        print("no differences in the compared sections")
        return 0

    changes = result.by_similarity(args.threshold) if args.patches_only else result.changes
    print(f"changes: {len(changes)}" + (" (patches only)" if args.patches_only else ""))
    print()
    print(f"{'offset':>10}  {'before':>8}  {'after':>8}  {'similar':>8}")
    for c in changes[:args.limit]:
        sim = "-" if c.similarity is None else f"{c.similarity:.2f}"
        print(f"{c.offset:>10}  {c.size_before:>8}  {c.size_after:>8}  {sim:>8}")
    if len(changes) > args.limit:
        print(f"... {len(changes) - args.limit} more")
    return 0


def add_parser(sub) -> None:
    p = sub.add_parser("firmdiff", help="compare two builds of the same binary")
    sp = p.add_subparsers(dest="firmdiff_command", required=True)

    c = sp.add_parser("compare", help="report where two ELF builds differ")
    c.add_argument("before")
    c.add_argument("after")
    c.add_argument("--arch", default="arm", choices=("arm", "arm64"))
    c.add_argument("--thumb", action="store_true")
    c.add_argument("--window", type=int, default=64,
                   help="bytes per comparison window (default 64)")
    c.add_argument("--patches-only", action="store_true",
                   help="only changes that kept most of their instructions")
    c.add_argument("--threshold", type=float, default=0.6)
    c.add_argument("--limit", type=int, default=40)
    c.set_defaults(func=_cmd_compare)
