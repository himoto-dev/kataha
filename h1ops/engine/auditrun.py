"""Run the audit across every stored detection and measure precision."""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from ..scanlog import ScanLog
from .audit import (
    AUDIT,
    AuditVerdict,
    behind_cache,
    executes_php,
    is_static_catchall,
    version_stated_by_product,
    waf_blocks_traversal,
)

SUMMARY = Path("runs/global/audit-summary.json")


@dataclass
class AuditRun:
    checked: int = 0
    true_positive: int = 0
    false_positive: int = 0
    unverifiable: int = 0
    by_reason: dict = field(default_factory=dict)
    started: float = field(default_factory=time.time)
    finished: float = 0.0

    @property
    def precision(self) -> float:
        judged = self.true_positive + self.false_positive
        return self.true_positive / judged if judged else 0.0

    def as_dict(self) -> dict:
        return {
            "checked": self.checked,
            "true_positive": self.true_positive,
            "false_positive": self.false_positive,
            "unverifiable": self.unverifiable,
            "precision": round(self.precision, 3),
            "by_reason": dict(self.by_reason),
            "duration_s": round(self.finished - self.started, 1),
        }



def _parse_product_version(detail: str) -> tuple[str, str]:
    """Split "<product> <version> has ..." when the product may contain spaces."""
    head = detail.split(" has ")[0].strip() if " has " in detail else detail.strip()
    if not head:
        return "", ""
    parts = head.rsplit(" ", 1)
    if len(parts) == 2 and re.match(r"^[0-9]", parts[1]):
        return parts[0], parts[1]
    return head, ""

def audit_software_signals(log: ScanLog, *, limit: int | None = None,
                           delay: float = 0.6) -> AuditRun:
    """Re-check every outdated-software signal against the live host."""
    run = AuditRun()
    # Only audit rows that are still in the candidate pool. Re-auditing rows the
    # loop already demoted made every round cost as much as the first and never
    # converged.
    rows = list(log.conn.execute(
        "SELECT id, host, handle, detail FROM signals "
        "WHERE kind='outdated-software' AND state != 'telemetry' ORDER BY id"))
    if limit:
        rows = rows[:limit]

    cache: dict[str, dict] = {}
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    fh = open(AUDIT, "a", encoding="utf-8")

    for row in rows:
        host = row["host"] or ""
        detail = row["detail"] or ""
        # The detail format is "<product> <version> has <n> known CVEs".
        # Product names contain spaces ("apache httpd", "microsoft iis"), so a
        # plain split puts "httpd" where the version belongs and every such
        # detection is then misread as a false positive.
        product, version = _parse_product_version(detail)

        if host not in cache:
            static, static_why = is_static_catchall(host)
            runs, runs_why = executes_php(host)
            cached, cache_why = behind_cache(host)
            cache[host] = {
                "static": static, "static_why": static_why,
                "runs": runs, "runs_why": runs_why,
                "cached": cached, "cache_why": cache_why,
                "waf": (False, ""),
            }
            time.sleep(delay)

        facts = cache[host]
        verdict = AuditVerdict(signal_id=row["id"], host=host, kind="outdated-software",
                               detail=detail)
        run.checked += 1

        # A client-side library is not a server product: judging it by whether
        # PHP executes is meaningless, and it is never a reportable CVE surface.
        from .audit import CLIENT_SIDE
        if product in CLIENT_SIDE:
            verdict.verdict = "false-positive"
            verdict.reason = "client-side-library"
            verdict.evidence = "%s is bundled client-side, not a server product" % product
        elif not version:
            verdict.verdict = "unverifiable"
            verdict.reason = "no-version"
        else:
            from .audit import host_alive
            alive, alive_why = host_alive(host)
            if not alive:
                # An unreachable host proves nothing about the detection.
                # Counting it as a false positive punished the scanner for the
                # target going away, which is not a detection defect.
                verdict.verdict = "unverifiable"
                verdict.reason = "unreachable"
                verdict.evidence = alive_why
            else:
                ok, why = version_stated_by_product(host, product, version)
                if ok:
                    verdict.verdict = "true-positive"
                    verdict.reason = "version-confirmed"
                    verdict.evidence = why
                elif "does not state" in why:
                    # The product answered and declares a different release, so
                    # the finding was true at scan time and has since been fixed.
                    verdict.verdict = "false-positive"
                    verdict.reason = "stale"
                    verdict.evidence = why
                else:
                    verdict.verdict = "false-positive"
                    verdict.reason = "version-misread"
                    verdict.evidence = why
            time.sleep(delay * 0.5)

        if verdict.verdict == "true-positive":
            run.true_positive += 1
        elif verdict.verdict == "false-positive":
            run.false_positive += 1
        else:
            run.unverifiable += 1
        run.by_reason[verdict.reason] = run.by_reason.get(verdict.reason, 0) + 1

        fh.write(json.dumps(verdict.as_dict(), ensure_ascii=False) + "\n")
        fh.flush()

    fh.close()
    run.finished = time.time()
    SUMMARY.write_text(json.dumps(run.as_dict(), indent=2), encoding="utf-8")
    return run
