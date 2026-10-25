"""Scope-driven recon orchestration. Every external command is explicit and logged."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from .config import Config
from .store import Store

USER_AGENT = "h1ops/0.1 (+internal operations toolkit)"


@dataclass
class CommandResult:
    stage: str
    argv: list[str]
    exit_code: int
    started: float
    finished: float
    stdout_path: str
    stderr_path: str
    dry_run: bool = False

    @property
    def duration(self) -> float:
        return self.finished - self.started

    def as_dict(self) -> dict:
        return {
            "stage": self.stage,
            "command": " ".join(self.argv),
            "exit_code": self.exit_code,
            "duration_s": round(self.duration, 2),
            "stdout": self.stdout_path,
            "stderr": self.stderr_path,
            "dry_run": self.dry_run,
        }


@dataclass
class ReconRun:
    handle: str
    root: Path
    results: list[CommandResult] = field(default_factory=list)
    endpoints: int = 0

    def as_dict(self) -> dict:
        return {
            "handle": self.handle,
            "root": str(self.root),
            "endpoints": self.endpoints,
            "commands": [r.as_dict() for r in self.results],
        }


def which(binary: str) -> str | None:
    return shutil.which(binary)


def run_stage(
    argv: Sequence[str],
    *,
    stage: str,
    cwd: Path,
    store: Store,
    handle: str,
    dry_run: bool,
    stdin_path: str | None = None,
) -> CommandResult:
    out = cwd / f"{stage}.out"
    err = cwd / f"{stage}.err"
    started = time.time()
    if dry_run:
        out.write_text("", encoding="utf-8")
        err.write_text("dry-run: command not executed\n", encoding="utf-8")
        finished = time.time()
        result = CommandResult(stage, list(argv), 0, started, finished, str(out), str(err), dry_run=True)
        store.log_run(handle, stage, " ".join(argv), started, finished, 0, str(cwd))
        return result

    stdin_handle = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
    try:
        with open(out, "wb") as fo, open(err, "wb") as fe:
            proc = subprocess.run(list(argv), stdin=stdin_handle, stdout=fo, stderr=fe, cwd=str(cwd))
        code = proc.returncode
    finally:
        if stdin_path:
            stdin_handle.close()  # type: ignore[union-attr]
    finished = time.time()
    store.log_run(handle, stage, " ".join(argv), started, finished, code, str(cwd))
    return CommandResult(stage, list(argv), code, started, finished, str(out), str(err))


def plan_subdomains(cfg: Config, domain: str) -> list[str]:
    return [cfg.recon.subfinder, "-d", domain, "-all", "-silent"]


def plan_httpx(cfg: Config, targets_file: str) -> list[str]:
    return [
        cfg.recon.httpx, "-l", targets_file, "-silent", "-json", "-sc", "-title", "-td",
        "-threads", str(cfg.recon.threads), "-rate-limit", str(cfg.recon.rate_limit),
    ]


def plan_nuclei(cfg: Config, targets_file: str) -> list[str]:
    return [
        cfg.recon.nuclei, "-l", targets_file, "-jsonl", "-silent",
        "-rate-limit", str(cfg.recon.rate_limit), "-c", str(cfg.recon.threads),
    ]


def plan_gau(cfg: Config, domain: str) -> list[str]:
    return [cfg.recon.gau, domain, "--threads", str(cfg.recon.threads)]


def parse_httpx_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def ingest_httpx(store: Store, handle: str, rows: list[dict]) -> int:
    count = 0
    for row in rows:
        url = row.get("url") or row.get("input")
        if not url:
            continue
        tech = row.get("tech")
        if isinstance(tech, list):
            tech = ",".join(str(t) for t in tech)
        store.upsert_endpoint(handle, str(url), row.get("status_code"), row.get("title"), tech)
        count += 1
    store.commit()
    return count


def recon(
    cfg: Config,
    store: Store,
    handle: str,
    domain: str,
    *,
    dry_run: bool = True,
    stages: Sequence[str] = ("subdomains", "httpx", "nuclei"),
) -> ReconRun:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = Path(cfg.recon.workdir) / handle / stamp
    root.mkdir(parents=True, exist_ok=True)
    run = ReconRun(handle=handle, root=root)

    subs_file = str(root / "subdomains.txt")
    live_file = str(root / "live.txt")

    if "subdomains" in stages:
        argv = plan_subdomains(cfg, domain)
        result = run_stage(argv, stage="subdomains", cwd=root, store=store, handle=handle, dry_run=dry_run)
        run.results.append(result)
        if dry_run:
            Path(subs_file).write_text("", encoding="utf-8")
        if not dry_run and not Path(subs_file).exists():
            src = Path(result.stdout_path)
            if src.exists():
                src.replace(subs_file)

    if "httpx" in stages:
        argv = plan_httpx(cfg, subs_file)
        result = run_stage(argv, stage="httpx", cwd=root, store=store, handle=handle, dry_run=dry_run, stdin_path=None)
        run.results.append(result)
        if not dry_run:
            run.endpoints = ingest_httpx(store, handle, parse_httpx_jsonl(Path(result.stdout_path)))
            urls = [row.get("url") for row in parse_httpx_jsonl(Path(result.stdout_path)) if row.get("url")]
            Path(live_file).write_text("\n".join(urls) + "\n", encoding="utf-8")

    if "nuclei" in stages:
        argv = plan_nuclei(cfg, live_file)
        result = run_stage(argv, stage="nuclei", cwd=root, store=store, handle=handle, dry_run=dry_run)
        run.results.append(result)

    (root / "run.json").write_text(json.dumps(run.as_dict(), indent=2), encoding="utf-8")
    return run

# --------------------------------------------------------------- passive probe

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@dataclass
class ProbeResult:
    url: str
    final_url: str = ""
    status: int = 0
    title: str = ""
    server: str = ""
    powered_by: str = ""
    content_type: str = ""
    length: int = 0
    location: str = ""
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status": self.status,
            "title": self.title,
            "server": self.server,
            "powered_by": self.powered_by,
            "content_type": self.content_type,
            "length": self.length,
            "location": self.location,
            "error": self.error,
        }


def _normalize(url: str) -> str:
    url = url.strip()
    if not url:
        return ""
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url
    return url


def probe_url(url: str, *, timeout: float = 10.0, max_redirects: int = 5) -> ProbeResult:
    """One read-only GET, following redirects manually so each hop is recorded."""
    current = _normalize(url)
    result = ProbeResult(url=current)
    if not current:
        result.error = "empty url"
        return result

    for _ in range(max_redirects + 1):
        req = urllib.request.Request(current, method="GET")
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(200_000)
                result.status = resp.status
                result.final_url = resp.geturl()
                headers = resp.headers
        except urllib.error.HTTPError as exc:
            body = b""
            try:
                body = exc.read(200_000)
            except Exception:  # noqa: BLE001
                pass
            result.status = exc.code
            result.final_url = current
            headers = exc.headers or {}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            result.error = f"{type(exc).__name__}: {getattr(exc, 'reason', exc)}"
            return result

        def h(name: str) -> str:
            try:
                return headers.get(name, "") or ""
            except AttributeError:
                return ""

        result.server = h("Server")
        result.powered_by = h("X-Powered-By")
        result.content_type = h("Content-Type")
        result.length = len(body)

        location = h("Location")
        if result.status in (301, 302, 303, 307, 308) and location:
            result.location = location
            current = urllib.parse.urljoin(current, location)
            continue

        if body:
            match = TITLE_RE.search(body.decode("utf-8", "replace"))
            if match:
                result.title = re.sub(r"\s+", " ", match.group(1)).strip()[:160]
        break

    return result


def probe_targets(
    store: Store,
    handle: str,
    urls: Sequence[str],
    *,
    rate: float = 1.0,
    timeout: float = 10.0,
    limit: int | None = None,
) -> list[ProbeResult]:
    """Rate-limited passive probing; every result lands in the endpoints table."""
    results: list[ProbeResult] = []
    delay = 1.0 / max(rate, 0.05)
    targets = list(dict.fromkeys(_normalize(u) for u in urls if u.strip()))
    if limit:
        targets = targets[:limit]

    for url in targets:
        probe = probe_url(url, timeout=timeout)
        results.append(probe)
        store.upsert_endpoint(handle, probe.url, probe.status, probe.title, probe.server)
        time.sleep(delay)
    store.commit()
    return results
