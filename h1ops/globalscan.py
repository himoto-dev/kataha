"""Resumable global scanner across every bounty program.

Design notes:
  * one JSONL work log per run, so a crash never loses progress
  * per-host profile is shallow (headers, title, forms, scripts count)
  * deep bundle harvesting is opt-in for hosts that look interesting
  * a single global token bucket keeps aggregate load polite
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from .deepscan import HostProfile, profile_host
from .store import Store

STATE = Path("runs/global")
WORKLOG = STATE / "worklog.jsonl"
FLAGS = STATE / "flags.jsonl"


@dataclass
class HostFlag:
    handle: str
    host: str
    reason: str
    detail: str = ""
    status: int = 0

    def as_dict(self) -> dict:
        return {
            "handle": self.handle,
            "host": self.host,
            "reason": self.reason,
            "detail": self.detail,
            "status": self.status,
        }


# Generic auth pages are everywhere; only flag genuinely administrative surfaces.
ADMIN_TITLE = (
    "admin panel", "admin console", "admin dashboard", "administrator",
    "control panel", "backoffice", "back office", "management console",
    "internal tools", "staff portal", "operator console", "superuser",
    "管理画面", "管理者", "管理コンソール",
)
# A host whose *name* says non-production. "api." and bare "dev" are excluded
# because api.<brand> is usually production.
NONPROD_HOST = ("-dev.", "-qa.", "-test.", "-staging.", "-stage.", "-uat.", "-sandbox.",
                "-preprod.", "-hotfix.", "-demo.", "staging.", "sandbox.", "uat.")


def classify(profile: HostProfile) -> list[HostFlag]:
    """Only emit signals that plausibly matter. A search box is not a finding."""
    flags: list[HostFlag] = []
    host = profile.url

    if profile.error or profile.status != 200:
        return flags

    # 1. authentication surface: password field is the real signal, not <form>
    if profile.password_inputs > 0:
        flags.append(HostFlag("", host, "auth-form",
                              "password_inputs=%d actions=%s" % (profile.password_inputs,
                                                                 ",".join(profile.form_actions[:2]) or "-"), 200))

    # 2. upload surface
    if profile.file_inputs > 0:
        flags.append(HostFlag("", host, "upload-form",
                              "file_inputs=%d actions=%s" % (profile.file_inputs,
                                                             ",".join(profile.form_actions[:2]) or "-"), 200))

    # 3. admin/management surface reachable at the root
    low = (profile.title or "").lower()
    if any(k in low for k in ADMIN_TITLE):
        flags.append(HostFlag("", host, "admin-surface", profile.title[:80], 200))

    # 4. API surface referenced from the landing page. Paths are only recorded;
    #    confirmation happens in a separate active pass (apiverify) because most
    #    of what a landing page references belongs to third-party SaaS.
    if profile.api_paths:
        flags.append(HostFlag("", host, "api-paths-unverified",
                              ",".join(profile.api_paths[:5]), 200))

    # 5. auth form with no CSP and no XFO: real clickjacking/CSRF surface
    critical_missing = [h for h in profile.missing_headers if h in ("content-security-policy", "x-frame-options")]
    if profile.password_inputs > 0 and len(critical_missing) == 2:
        flags.append(HostFlag("", host, "weak-headers-auth", ",".join(critical_missing), 200))

    # 6. host name marks a non-production environment
    name = profile.final_url.lower().split("://")[-1].split("/")[0]
    if any(k in name for k in NONPROD_HOST):
        flags.append(HostFlag("", host, "nonprod-host", profile.final_url[:100], 200))

    return flags


def reclassify() -> dict:
    """Re-apply the current classifier to stored worklog rows (no network)."""
    if not WORKLOG.exists():
        return {"rows": 0, "flags": 0}
    rows = []
    for line in WORKLOG.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    FLAGS.parent.mkdir(parents=True, exist_ok=True)
    tmp = FLAGS.with_suffix(".tmp")
    count = 0
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in rows:
            profile = HostProfile(url=row.get("url", ""))
            profile.status = row.get("status", 0)
            profile.final_url = row.get("final_url", "")
            profile.title = row.get("title", "")
            profile.server = row.get("server", "")
            profile.missing_headers = row.get("missing_headers", [])
            profile.forms = row.get("forms", 0)
            profile.inputs = row.get("inputs", 0)
            profile.password_inputs = row.get("password_inputs", 0)
            profile.file_inputs = row.get("file_inputs", 0)
            profile.form_actions = row.get("form_actions", [])
            profile.api_paths = row.get("api_paths", [])
            profile.error = row.get("error", "")
            for flag in classify(profile):
                flag.handle = row.get("handle", "")
                fh.write(json.dumps(flag.as_dict(), ensure_ascii=False) + chr(10))
                count += 1
    tmp.replace(FLAGS)
    return {"rows": len(rows), "flags": count}


def iter_targets(store: Store, handles: list[str] | None = None, min_score: float = 0.0):
    """Yield (handle, url) pairs ordered by program priority file when present."""
    priority_path = Path("runs/program-priority.json")
    order: list[str] = []
    if priority_path.exists():
        data = json.loads(priority_path.read_text(encoding="utf-8"))
        order = [p["handle"] for p in data if p.get("score", 0) >= min_score]
    if handles:
        order = handles
    seen: set[str] = set()
    for handle in order:
        if handle in seen:
            continue
        seen.add(handle)
        for row in store.scopes(handle):
            kind = (row["asset_type"] or "").upper()
            if kind not in ("URL", "WILDCARD"):
                continue
            ident = (row["asset_identifier"] or "").strip()
            if not ident:
                continue
            if kind == "WILDCARD":
                ident = ident[2:] if ident.startswith("*.") else ident
            yield handle, ident, row["eligible_for_bounty"]


def load_done() -> set[str]:
    done: set[str] = set()
    if WORKLOG.exists():
        for line in WORKLOG.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            done.add(row.get("key", ""))
    return done


def append(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, ensure_ascii=False) + "\n")


@dataclass
class BatchResult:
    scanned: int = 0
    skipped: int = 0
    flagged: int = 0
    errors: int = 0
    programs: set = field(default_factory=set)
    started: float = field(default_factory=time.time)
    finished: float = 0.0

    def as_dict(self) -> dict:
        return {
            "scanned": self.scanned,
            "skipped": self.skipped,
            "flagged": self.flagged,
            "errors": self.errors,
            "programs": len(self.programs),
            "duration_s": round(self.finished - self.started, 1),
        }


def run_batch(
    store: Store,
    *,
    handles: list[str] | None = None,
    limit: int | None = None,
    delay: float = 0.5,
    resume: bool = True,
    deep: bool = False,
) -> BatchResult:
    result = BatchResult()
    done = load_done() if resume else set()
    STATE.mkdir(parents=True, exist_ok=True)

    for handle, target, bounty in iter_targets(store, handles):
        key = handle + "|" + target
        if key in done:
            result.skipped += 1
            continue
        if limit is not None and result.scanned >= limit:
            break

        profile = profile_host(target)
        result.scanned += 1
        result.programs.add(handle)
        if profile.error:
            result.errors += 1

        row = profile.as_dict()
        row["handle"] = handle
        row["key"] = key
        row["bounty"] = bool(bounty)
        row["ts"] = time.time()
        append(WORKLOG, row)

        for flag in classify(profile):
            flag.handle = handle
            append(FLAGS, flag.as_dict())
            result.flagged += 1

        store.upsert_endpoint(handle, profile.url, profile.status, profile.title, profile.server)
        time.sleep(delay)

    store.commit()
    result.finished = time.time()
    return result


def flag_summary() -> dict:
    counts: dict[str, int] = {}
    if not FLAGS.exists():
        return counts
    for line in FLAGS.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        counts[row.get("reason", "?")] = counts.get(row.get("reason", "?"), 0) + 1
    return counts

def run_batch_concurrent(
    store: Store,
    *,
    handles: list[str] | None = None,
    limit: int | None = None,
    workers: int = 8,
    rate: float = 4.0,
    resume: bool = True,
) -> BatchResult:
    """Same as run_batch but with a bounded worker pool and a shared token bucket."""
    import threading

    result = BatchResult()
    done = load_done() if resume else set()
    STATE.mkdir(parents=True, exist_ok=True)

    lock = threading.Lock()
    bucket = {"tokens": float(workers), "updated": time.time()}
    bucket_lock = threading.Lock()

    def take() -> None:
        while True:
            with bucket_lock:
                now = time.time()
                bucket["tokens"] = min(float(workers), bucket["tokens"] + (now - bucket["updated"]) * rate)
                bucket["updated"] = now
                if bucket["tokens"] >= 1.0:
                    bucket["tokens"] -= 1.0
                    return
                wait = (1.0 - bucket["tokens"]) / rate
            time.sleep(wait)

    queue: list[tuple[str, str, bool]] = []
    for handle, target, bounty in iter_targets(store, handles):
        key = handle + "|" + target
        if key in done:
            result.skipped += 1
            continue
        queue.append((handle, target, bounty))
    if limit is not None:
        queue = queue[:limit]

    def worker() -> None:
        while True:
            with lock:
                if not queue:
                    return
                handle, target, bounty = queue.pop(0)
            take()
            try:
                profile = profile_host(target)
            except Exception:  # noqa: BLE001
                with lock:
                    result.errors += 1
                continue

            row = profile.as_dict()
            row["handle"] = handle
            row["key"] = handle + "|" + target
            row["bounty"] = bool(bounty)
            row["ts"] = time.time()

            flags = classify(profile)
            with lock:
                append(WORKLOG, row)
                for flag in flags:
                    flag.handle = handle
                    append(FLAGS, flag.as_dict())
                    result.flagged += 1
                result.scanned += 1
                result.programs.add(handle)
                if profile.error:
                    result.errors += 1
                store.upsert_endpoint(handle, profile.url, profile.status, profile.title, profile.server)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    store.commit()
    result.finished = time.time()
    return result

# Program-specific request ceilings. The authoritative list is written by
# h1ops.policycheck into runs/global/policy-summary.json; the literals below are
# a safety net for the programs we already know we scan most often.
PROGRAM_RATE_CAP = {
    "visa": 1.0,
    "kiwicom": 2.0,
    "nba-public": 3.0,
    "indrive": 5.0,
    "flutteruki": 5.0,
    "amazonvrp": 5.0,
    "krisp": 5.0,
    "bykea": 5.0,
    "acronis": 5.0,
    "1win_com": 5.0,
    "cs_money": 5.0,
    "okg": 5.0,
    "ring": 5.0,
    "wickr": 5.0,
    "kayak": 10.0,
}
GLOBAL_RATE_CAP = 10.0
POLICY_SUMMARY = Path("runs/global/policy-summary.json")


def _load_policy_limits() -> dict[str, float]:
    """Read every published ceiling so a new program is honoured automatically."""
    limits: dict[str, float] = {}
    try:
        rows = json.loads(POLICY_SUMMARY.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return limits
    for row in rows:
        value = (row.get("rate_limit") or "").strip()
        if not value:
            continue
        try:
            limits[row["handle"]] = float(value.split()[0])
        except (ValueError, IndexError, KeyError):
            continue
    return limits


def effective_rate(handle: str, requested: float) -> float:
    """Never exceed the ceiling a program published in its policy."""
    caps = dict(PROGRAM_RATE_CAP)
    caps.update(_load_policy_limits())
    return min(requested, caps.get(handle, GLOBAL_RATE_CAP))
