"""Unattended job runner for DSH Automation Tasks.

Every job is deterministic and idempotent: it reads the local store, calls the
API only when required, writes a JSON report, and returns a short summary that
an agent can relay verbatim. Locking prevents overlapping runs.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from . import config as config_mod
from .client import H1AuthError, H1Client, H1Error
from .policy import Policy
from .scope import export_targets, sync_program, sync_programs
from .store import Store

STATE_DIR = Path("state")
REPORT_DIR = STATE_DIR / "reports"
LOCK_DIR = STATE_DIR / "locks"
LOG_PATH = STATE_DIR / "automation.log"

DEFAULT_LOCK_TTL = 3600


class JobBlocked(Exception):
    """Raised when a precondition (credentials, config) is missing."""


@dataclass
class JobResult:
    job: str
    ok: bool = True
    started: float = field(default_factory=time.time)
    finished: float = 0.0
    summary: dict[str, Any] = field(default_factory=dict)
    actions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)

    def done(self) -> "JobResult":
        self.finished = time.time()
        return self

    @property
    def duration(self) -> float:
        return round(self.finished - self.started, 2)

    def as_dict(self) -> dict:
        return {
            "job": self.job,
            "ok": self.ok,
            "started_at": _iso(self.started),
            "finished_at": _iso(self.finished),
            "duration_s": self.duration,
            "summary": self.summary,
            "actions": self.actions,
            "warnings": self.warnings,
            "blocked": self.blocked,
        }

    def headline(self) -> str:
        if self.blocked:
            return f"{self.job}: BLOCKED - " + "; ".join(self.blocked)
        if not self.ok:
            return f"{self.job}: FAILED - " + "; ".join(self.warnings or ["unknown error"])
        bits = [f"{k}={v}" for k, v in self.summary.items() if not isinstance(v, (list, dict))]
        return f"{self.job}: ok ({self.duration}s) " + " ".join(bits)


def _iso(ts: float) -> str:
    if not ts:
        return ""
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))


def _ensure_dirs() -> None:
    for d in (STATE_DIR, REPORT_DIR, LOCK_DIR):
        d.mkdir(parents=True, exist_ok=True)


@contextmanager
def job_lock(job: str, ttl: int = DEFAULT_LOCK_TTL) -> Iterator[bool]:
    """Exclusive per-job lock. Yields False when another run holds it."""
    _ensure_dirs()
    path = LOCK_DIR / f"{job}.lock"
    acquired = False
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, json.dumps({"pid": os.getpid(), "at": time.time()}).encode("utf-8"))
        os.close(fd)
        acquired = True
    except FileExistsError:
        try:
            age = time.time() - path.stat().st_mtime
        except OSError:
            age = 0
        if age > ttl:
            path.unlink(missing_ok=True)
            return (yield from job_lock(job, ttl))
        yield False
        return
    try:
        yield True
    finally:
        if acquired:
            path.unlink(missing_ok=True)


def log_line(message: str) -> None:
    _ensure_dirs()
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(f"[{stamp}] {message}\n")


def write_report(result: JobResult) -> Path:
    _ensure_dirs()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = REPORT_DIR / f"{result.job}-{stamp}.json"
    payload = result.as_dict()
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    (REPORT_DIR / f"{result.job}-latest.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return path


def read_latest(job: str) -> dict | None:
    path = REPORT_DIR / f"{job}-latest.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def _require_credentials(cfg) -> None:
    missing = []
    if not cfg.username or cfg.username == "PENDING_USERNAME":
        missing.append("H1 username (config.toml: username)")
    if not cfg.token:
        missing.append("H1 API token (config.toml: token)")
    if missing:
        raise JobBlocked("missing " + " and ".join(missing))


def _client(cfg, handle: str | None = None) -> H1Client:
    rate = cfg.rate_for(handle)
    return H1Client(
        cfg.username,
        cfg.token,
        base_url=cfg.base_url,
        rate=rate.requests_per_second,
        burst=rate.burst,
        dry_run=False,
    )


# --------------------------------------------------------------------- jobs


def job_sync(cfg, store: Store, *, handles: list[str] | None = None, export: bool = True) -> JobResult:
    result = JobResult("sync")
    _require_credentials(cfg)
    client = _client(cfg)

    targets = handles or [r["handle"] for r in store.programs()]
    if not targets:
        targets = sync_programs(client, store)
        result.actions.append(f"discovered {len(targets)} programs")

    total_scopes = 0
    for handle in targets:
        try:
            report = sync_program(client, store, handle)
        except H1Error as exc:
            result.warnings.append(f"{handle}: {exc}")
            continue
        total_scopes += report.scopes
        result.actions.append(f"{handle}: {report.scopes} scopes, {report.exclusions} exclusions")
        if export:
            export_targets(store, handle, Path("targets"))

    result.summary = {
        "programs": len(targets),
        "scopes": total_scopes,
        "exported": str(Path("targets").resolve()) if export else "no",
    }
    return result.done()


def job_watch(cfg, store: Store, *, handles: list[str] | None = None) -> JobResult:
    """Poll own reports and flag anything that changed state since last run."""
    result = JobResult("watch")
    _require_credentials(cfg)
    client = _client(cfg)

    previous = read_latest("watch") or {}
    seen: dict[str, str] = (previous.get("summary") or {}).get("states", {}) or {}

    current: dict[str, str] = {}
    changes: list[str] = []
    for item in client.my_reports():
        rid = str(item.get("id") or "")
        attrs = item.get("attributes") or {}
        state = str(attrs.get("state") or "")
        current[rid] = state
        if rid in seen and seen[rid] != state:
            changes.append(f"report {rid}: {seen[rid]} -> {state} ({attrs.get('title', '')})")

    result.summary = {"reports": len(current), "changed": len(changes), "states": current}
    result.actions = changes
    if changes:
        result.warnings = changes
    return result.done()


def job_digest(cfg, store: Store, *, handles: list[str] | None = None) -> JobResult:
    """Daily state-of-play across findings, drafts and submissions."""
    result = JobResult("digest")
    findings = [dict(r) for r in store.findings()]
    drafts = [f for f in findings if f["status"] == "draft"]
    submitted = [f for f in findings if f["status"] == "submitted"]

    stale: list[str] = []
    now = time.time()
    for f in drafts:
        age_h = (now - float(f.get("created_at") or now)) / 3600
        if age_h >= 24:
            stale.append(f"finding {f['id']} idle {age_h:.0f}h: {f['title']}")

    caps = {}
    for handle in {f["handle"] for f in findings}:
        policy = Policy(cfg, store)
        decision = policy.check_submission(handle)
        caps[handle] = decision.remaining_today

    result.summary = {
        "findings": len(findings),
        "draft": len(drafts),
        "submitted": len(submitted),
        "stale": len(stale),
        "remaining_quota": caps,
    }
    result.actions = stale
    if stale:
        result.warnings = stale
    return result.done()


def job_recon(cfg, store: Store, *, handles: list[str] | None = None, live: bool = True) -> JobResult:
    """Run recon for every cached program that has an exported domain list."""
    from .recon import recon as run_recon

    result = JobResult("recon")
    root = Path("targets")
    targets = handles or [r["handle"] for r in store.programs()]
    if not targets:
        result.ok = False
        result.warnings.append("no programs cached; run sync first")
        return result.done()

    ran = 0
    endpoints = 0
    for handle in targets:
        domain_file = root / handle / "domain.txt"
        wildcard_file = root / handle / "wildcard.txt"
        source = domain_file if domain_file.exists() else wildcard_file
        if not source.exists():
            result.warnings.append(f"{handle}: no domain/wildcard scope file")
            continue
        domains = [line.strip() for line in source.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not domains:
            result.warnings.append(f"{handle}: empty scope file")
            continue
        run = run_recon(cfg, store, handle, domains[0].lstrip("*."), dry_run=not live, stages=("subdomains", "httpx"))
        endpoints += run.endpoints
        ran += 1
        result.actions.append(f"{handle}: {run.endpoints} live endpoints ({run.root})")

    result.summary = {"programs_run": ran, "endpoints": endpoints, "live": live}
    return result.done()


def job_audit(cfg, store: Store, *, handles: list[str] | None = None) -> JobResult:
    """Check pending drafts for the defects reviewers bounce."""
    result = JobResult("audit")
    problems: list[str] = []
    checked = 0
    for row in store.findings(status="draft"):
        checked += 1
        body = row["detail"] or ""
        issues = []
        if "## Steps to reproduce" not in body:
            issues.append("no steps section")
        if body.count("\n") < 15:
            issues.append("body under 15 lines")
        if not row["cvss_vector"]:
            issues.append("no CVSS vector")
        if row["severity"] in (None, "", "critical") and not row["cvss_score"]:
            issues.append("severity not derived from CVSS")
        if issues:
            problems.append(f"finding {row['id']}: " + ", ".join(issues))

    result.summary = {"checked": checked, "problems": len(problems)}
    result.actions = problems
    if problems:
        result.warnings = problems
    return result.done()


def job_deepscan(cfg, store: Store, *, handles: list[str] | None = None) -> JobResult:
    """Profile every web scope for the target programs and flag host-count drift."""
    from .deepscan import diff_with_previous, save_scan, scan_program

    result = JobResult("deepscan")
    targets = handles or ["pixiv", "playstation", "nintendo"]
    previous = read_latest("deepscan") or {}
    prev_counts: dict = (previous.get("summary") or {}).get("counts", {}) or {}

    counts: dict = {}
    diffs: dict = {}
    for handle in targets:
        scopes = [r for r in store.scopes(handle) if (r["asset_type"] or "").upper() in ("URL", "WILDCARD")]
        if not scopes:
            result.warnings.append(handle + ": no web scopes")
            counts[handle] = 0
            continue
        scan = scan_program(store, handle, max_hosts=30, delay=0.4)
        path = save_scan(scan)
        counts[handle] = len(scan.hosts)
        result.actions.append(
            "%s: %d hosts, %d endpoints -> %s"
            % (handle, len(scan.hosts), len(scan.bundle_summary.get("endpoints", [])), path)
        )

        diff = diff_with_previous(handle, path)
        diffs[handle] = {
            "added_hosts": diff.get("added_hosts", []),
            "status_changes": diff.get("status_changes", []),
            "added_endpoints": diff.get("added_endpoints", [])[:40],
            "changed": diff.get("changed", False),
        }
        if diff.get("changed"):
            result.warnings.append(
                "%s: surface changed (+%d hosts, %d status changes, +%d endpoints)"
                % (
                    handle,
                    len(diff.get("added_hosts", [])),
                    len(diff.get("status_changes", [])),
                    len(diff.get("added_endpoints", [])),
                )
            )
        if prev_counts.get(handle) and counts[handle] != prev_counts[handle]:
            result.warnings.append(
                "%s: host count changed %s -> %s" % (handle, prev_counts[handle], counts[handle])
            )

    result.summary = {"programs": len(counts), "counts": counts, "diffs": diffs}
    return result.done()


def job_apiverify(cfg, store: Store, *, handles: list[str] | None = None) -> JobResult:
    """Confirm which passively-found API paths actually answer with JSON."""
    from .apipass import verify_pending

    result = JobResult("apiverify")
    res = verify_pending()
    result.summary = res.as_dict()
    if res.json_hits:
        result.actions.append("%d JSON endpoints confirmed" % res.json_hits)
    result.warnings.append("%d third-party paths skipped" % res.third_party)
    return result.done()


def job_software(cfg, store: Store, *, handles: list[str] | None = None) -> JobResult:
    """Fingerprint software on known-live hosts and match versions against NVD."""
    from .engine.software import scan_hosts
    from .engine.cycle import live_hosts
    from .scanlog import ScanLog

    result = JobResult("software")
    handles = handles or []
    if not handles:
        rows = list(store.conn.execute(
            "SELECT handle FROM programs WHERE raw LIKE '%\"offers_bounties\": true%' LIMIT 40"))
        handles = [r["handle"] for r in rows]

    total = 0
    for h in handles[:12]:
        hosts = live_hosts(h, limit=25)
        if not hosts:
            continue
        found = scan_hosts(hosts, delay=0.3)
        total += len(found)
        for f in found:
            result.actions.append("%s %s %s cves=%d" % (
                f.host, f.product, f.version, f.cve_count))
        if found:
            log = ScanLog("runs/scandata.sqlite3")
            try:
                rid = "software-" + h
                log.start_run(rid, scope="%d hosts" % len(hosts), depth=1, strategy="software")
                for f in found:
                    log.add_signal(run_id=rid, kind="outdated-software",
                                   url=f.url, host=f.host, handle=h,
                                   confidence=f.confidence,
                                   detail="%s %s has %d known CVEs; top %s score %s" % (
                                       f.product, f.version, f.cve_count,
                                       f.top_cve.get("id"), f.top_cve.get("score")),
                                   evidence=json.dumps(f.top_cve, ensure_ascii=False)[:1500],
                                   note="software")
                log.finish_run(rid, hosts=len(hosts), probes=len(hosts) * 7,
                               signals=len(found), notes="software axis")
            finally:
                log.close()
        time.sleep(1.0)

    result.summary = {"handles": len(handles), "findings": total}
    return result.done()


def job_improve(cfg, store: Store, *, handles: list[str] | None = None) -> JobResult:
    """Run the audit -> improve -> re-measure loop and report where it stopped."""
    from .engine.loop import run as run_loop, status

    result = JobResult("improve")
    before = status()
    outcome = run_loop(max_rounds=3)
    after = status()

    result.notes = "precision %.3f -> %.3f, stop=%s" % (
        before["precision"], after["precision"], outcome["stop"])
    for r in outcome["rounds"]:
        result.notes += " | r%d %s: %.3f -> %.3f" % (
            r["round"], r["action"][:40], r["precision_before"], r["precision_after"])
    result.count = len(outcome["rounds"])
    return result


JOBS: dict[str, Callable[..., JobResult]] = {
    "sync": job_sync,
    "improve": job_improve,
    "apiverify": job_apiverify,
    "deepscan": job_deepscan,
    "watch": job_watch,
    "digest": job_digest,
    "recon": job_recon,
    "audit": job_audit,
    "software": job_software,
}


def run(job: str, *, config_path: str = "config.toml", handles: list[str] | None = None,
        live: bool = True, lock: bool = True) -> JobResult:
    if job not in JOBS:
        raise ValueError(f"unknown job {job!r}; known: {', '.join(sorted(JOBS))}")

    cfg = config_mod.load(config_path)
    store = Store(cfg.db_path)

    if lock:
        with job_lock(job) as acquired:
            if not acquired:
                blocked = JobResult(job, ok=False)
                blocked.blocked.append("another run holds the lock")
                blocked.done()
                log_line(f"{job}: skipped (locked)")
                write_report(blocked)
                return blocked
            return _execute(job, cfg, store, handles, live)
    return _execute(job, cfg, store, handles, live)


def _execute(job: str, cfg, store: Store, handles: list[str] | None, live: bool) -> JobResult:
    fn = JOBS[job]
    try:
        kwargs: dict[str, Any] = {}
        if handles:
            kwargs["handles"] = handles
        if job == "recon":
            kwargs["live"] = live
        if job in ("deepscan", "apiverify", "software"):
            kwargs.pop("live", None)
        if job == "sync":
            kwargs["export"] = True
        result = fn(cfg, store, **kwargs)
    except JobBlocked as exc:
        result = JobResult(job, ok=False)
        result.blocked.append(str(exc))
        result.done()
    except H1AuthError as exc:
        result = JobResult(job, ok=False)
        result.blocked.append(f"auth: {exc}")
        result.done()
    except Exception as exc:  # noqa: BLE001 - a scheduled job must never crash the host
        result = JobResult(job, ok=False)
        result.warnings.append(f"{type(exc).__name__}: {exc}")
        result.done()
    finally:
        store.close()

    path = write_report(result)
    log_line(f"{result.headline()} -> {path}")
    return result


def list_jobs() -> list[dict]:
    return [{"job": name, "last": read_latest(name)} for name in sorted(JOBS)]
