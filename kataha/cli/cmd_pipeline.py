"""kataha pipeline -- carry a finding from observation to submission.

    python -m kataha.cli.main pipeline check  kataha/knowledge/findings/xstream.json
    python -m kataha.cli.main pipeline list

The command reports what the gates say. It does not decide that a finding is
good; it decides whether the finding is allowed to claim what it claims.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from kataha.core.findings import Finding, Stage
from kataha.services import pipeline

FINDINGS_DIR = Path("kataha/knowledge/findings")

def _load(path: Path) -> Finding:
    return Finding.from_dict(json.loads(path.read_text(encoding="utf-8")))

def _target_for(finding: Finding, explicit: str | None) -> pipeline.Target | None:
    if explicit:
        return pipeline.TARGETS.get(explicit)
    if finding.platform == "intigriti":
        return pipeline.INTIGRITI
    if finding.platform == "github":
        return pipeline.GITHUB_ADVISORY
    return None

def _cmd_check(args) -> int:
    path = Path(args.path)
    if not path.exists():
        print(f"no such finding: {path}", file=sys.stderr)
        return 2
    finding = _load(path)
    target = _target_for(finding, args.target)
    result = pipeline.advance(finding, target)

    print(f"{finding.id}  {finding.title}")
    print(f"  target   {finding.target}")
    print(f"  platform {finding.platform or '-'} / {finding.programme or '-'}")
    print(f"  severity {finding.severity}")
    print()
    print(pipeline.summarise(finding, target))
    print()
    print(f"reached: {result.reached.value}")
    if result.blocked_at is not None:
        print(f"blocked at: {result.blocked_at.value}")
        for reason in result.reasons:
            print(f"  - {reason}")
    if args.write and result.moved:
        path.write_text(
            json.dumps(finding.to_dict(), ensure_ascii=False, indent=1) + "\n",
            encoding="utf-8",
        )
        print(f"\nstage written back to {path}")
    return 0

def _cmd_list(args) -> int:
    if not FINDINGS_DIR.exists():
        print("no findings directory yet")
        return 0
    rows = []
    for path in sorted(FINDINGS_DIR.glob("*.json")):
        try:
            f = _load(path)
        except Exception as exc:
            rows.append((path.name, "unreadable", str(exc)[:40]))
            continue
        rows.append((path.name, f.stage.value, f.severity))
    width = max((len(r[0]) for r in rows), default=10)
    for name, stage, severity in rows:
        print(f"{name:<{width}}  {stage:<12} {severity}")
    return 0

def _cmd_packet(args) -> int:
    from kataha.services import packet

    path = Path(args.path)
    if not path.exists():
        print(f"no such finding: {path}", file=sys.stderr)
        return 2
    finding = _load(path)
    built = packet.build(finding, _target_for(finding, args.target))
    text = packet.render(built)
    if args.write:
        out = Path(args.write)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {out}")
    else:
        print(text)
    return 0


def add_parser(sub) -> None:
    p = sub.add_parser("pipeline", help="carry a finding from observation to submission")
    sp = p.add_subparsers(dest="pipeline_command", required=True)

    check = sp.add_parser("check", help="report which gates pass")
    check.add_argument("path", help="path to a finding JSON file")
    check.add_argument("--target", default=None,
                       help="submission target (github-advisory, intigriti)")
    check.add_argument("--write", action="store_true",
                       help="write the advanced stage back to the file")
    check.set_defaults(func=_cmd_check)

    pk = sp.add_parser("packet", help="render everything needed to file one finding")
    pk.add_argument("path", help="path to a finding JSON file")
    pk.add_argument("--target", default=None)
    pk.add_argument("--write", default=None,
                    help="write the packet here instead of stdout")
    pk.set_defaults(func=_cmd_packet)

    lst = sp.add_parser("list", help="list known findings and their stages")
    lst.set_defaults(func=_cmd_list)
