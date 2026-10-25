"""Report generation from the local findings store."""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .store import Store

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}
PROGRAM_LABEL = {
    "pixiv": "pixiv",
    "playstation": "PlayStation",
    "nintendo": "Nintendo",
}


@dataclass
class ReportBundle:
    path: Path
    findings: int
    by_program: dict = field(default_factory=dict)
    by_severity: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "path": str(self.path),
            "findings": self.findings,
            "by_program": self.by_program,
            "by_severity": self.by_severity,
        }


def _table(rows: list[dict], columns: list[str]) -> str:
    if not rows:
        return "_なし_\n"
    head = "| " + " | ".join(columns) + " |"
    sep = "|" + "|".join(["---"] * len(columns)) + "|"
    body = []
    for row in rows:
        cells = []
        for c in columns:
            value = str(row.get(c, "")).replace("|", "\\|").replace("\n", " ")
            cells.append(value[:160])
        body.append("| " + " | ".join(cells) + " |")
    return "\n".join([head, sep] + body) + "\n"


def generate(store: Store, out_path: str | Path = "reports/findings.md") -> ReportBundle:
    rows = [dict(r) for r in store.findings()]
    rows.sort(key=lambda r: (r.get("handle") or "", SEVERITY_ORDER.get((r.get("severity") or "").lower(), 9)))

    by_program: dict[str, list] = defaultdict(list)
    for r in rows:
        by_program[r.get("handle") or "unknown"].append(r)

    sev_counter = Counter((r.get("severity") or "info").lower() for r in rows)

    lines: list[str] = []
    lines.append("# 脆弱性候補レポート\n")
    lines.append("生成: " + time.strftime("%Y-%m-%d %H:%M:%S%z") + "\n")
    lines.append("## サマリ\n")
    lines.append(_table(
        [
            {"program": PROGRAM_LABEL.get(h, h), "count": len(v),
             "critical": sum(1 for r in v if (r.get("severity") or "").lower() == "critical"),
             "high": sum(1 for r in v if (r.get("severity") or "").lower() == "high"),
             "medium": sum(1 for r in v if (r.get("severity") or "").lower() == "medium"),
             "low": sum(1 for r in v if (r.get("severity") or "").lower() == "low"),
             "info": sum(1 for r in v if (r.get("severity") or "").lower() == "info")}
            for h, v in sorted(by_program.items())
        ],
        ["program", "count", "critical", "high", "medium", "low", "info"],
    ))

    for handle in sorted(by_program):
        items = by_program[handle]
        lines.append("\n## " + PROGRAM_LABEL.get(handle, handle) + "\n")
        lines.append(_table(
            [
                {
                    "id": r.get("id"),
                    "severity": (r.get("severity") or "info").upper(),
                    "class": r.get("vuln_class") or "-",
                    "title": r.get("title"),
                    "asset": r.get("asset"),
                }
                for r in items
            ],
            ["id", "severity", "class", "title", "asset"],
        ))
        for r in items:
            lines.append("\n### #%s %s\n" % (r.get("id"), r.get("title")))
            lines.append("- 重要度: **%s**" % (r.get("severity") or "info").upper())
            lines.append("- 分類: %s" % (r.get("vuln_class") or "-"))
            lines.append("- 対象: %s" % (r.get("asset") or "-"))
            lines.append("- 状態: %s" % (r.get("status") or "-"))
            detail = (r.get("detail") or "").strip()
            if detail:
                lines.append("\n" + detail + "\n")

    lines.append("\n---\n")
    lines.append("## 判定の内訳\n")
    lines.append("本レポートの所見は、いずれも**未確定または情報レベル**である。"
                 "severity はローカル評価であり、HackerOne の triage 結果ではない。\n")

    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")

    return ReportBundle(
        path=path,
        findings=len(rows),
        by_program={h: len(v) for h, v in by_program.items()},
        by_severity=dict(sev_counter),
    )


def coverage(store: Store, root: str = "runs/deepscan") -> dict:
    """Summarize what has actually been scanned, from artifacts on disk."""
    out = {}
    base = Path(root)
    if not base.exists():
        return out
    for d in sorted(base.iterdir()):
        if not d.is_dir():
            continue
        files = sorted(d.glob("*.json"))
        if not files:
            continue
        latest = json.loads(files[-1].read_text(encoding="utf-8"))
        hosts = latest.get("hosts", [])
        out[d.name] = {
            "scans": len(files),
            "hosts": len(hosts),
            "reachable": sum(1 for h in hosts if h.get("status") == 200),
            "last": files[-1].name,
        }
    return out
