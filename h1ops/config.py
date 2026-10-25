"""Configuration loading: TOML file plus environment overrides."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class RateConfig:
    requests_per_second: float = 2.0
    burst: int = 4


@dataclass
class SafetyConfig:
    dry_run: bool = True
    require_confirm: bool = True
    max_submissions_per_day: int = 10


@dataclass
class ReconConfig:
    workdir: str = "runs"
    subfinder: str = "subfinder"
    httpx: str = "httpx"
    nuclei: str = "nuclei"
    gau: str = "gau"
    threads: int = 20
    rate_limit: int = 30


@dataclass
class ProgramOverride:
    requests_per_second: float | None = None
    max_submissions_per_day: int | None = None
    notes: str = ""


@dataclass
class Config:
    username: str = ""
    token: str = ""
    base_url: str = "https://api.hackerone.com/v1"
    db_path: str = "h1ops.db"
    capsolver_key: str = ""
    rate: RateConfig = field(default_factory=RateConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    recon: ReconConfig = field(default_factory=ReconConfig)
    programs: dict[str, ProgramOverride] = field(default_factory=dict)

    def program(self, handle: str) -> ProgramOverride:
        return self.programs.get(handle, ProgramOverride())

    def rate_for(self, handle: str | None) -> RateConfig:
        if handle:
            override = self.program(handle)
            if override.requests_per_second is not None:
                return RateConfig(override.requests_per_second, self.rate.burst)
        return self.rate

    def daily_cap_for(self, handle: str | None) -> int:
        if handle:
            override = self.program(handle)
            if override.max_submissions_per_day is not None:
                return override.max_submissions_per_day
        return self.safety.max_submissions_per_day


def _bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def load(path: str | Path = "config.toml") -> Config:
    data: dict = {}
    p = Path(path)
    if p.exists():
        data = tomllib.loads(p.read_text(encoding="utf-8"))

    cfg = Config(
        username=str(data.get("username", "")),
        token=str(data.get("token", "")),
        base_url=str(data.get("base_url", Config.base_url)),
        db_path=str(data.get("db_path", Config.db_path)),
        capsolver_key=str(data.get("capsolver_key", "")),
    )

    rate = data.get("rate", {})
    cfg.rate = RateConfig(
        requests_per_second=float(rate.get("requests_per_second", cfg.rate.requests_per_second)),
        burst=int(rate.get("burst", cfg.rate.burst)),
    )

    safety = data.get("safety", {})
    cfg.safety = SafetyConfig(
        dry_run=bool(safety.get("dry_run", cfg.safety.dry_run)),
        require_confirm=bool(safety.get("require_confirm", cfg.safety.require_confirm)),
        max_submissions_per_day=int(safety.get("max_submissions_per_day", cfg.safety.max_submissions_per_day)),
    )

    recon = data.get("recon", {})
    cfg.recon = ReconConfig(
        workdir=str(recon.get("workdir", cfg.recon.workdir)),
        subfinder=str(recon.get("subfinder", cfg.recon.subfinder)),
        httpx=str(recon.get("httpx", cfg.recon.httpx)),
        nuclei=str(recon.get("nuclei", cfg.recon.nuclei)),
        gau=str(recon.get("gau", cfg.recon.gau)),
        threads=int(recon.get("threads", cfg.recon.threads)),
        rate_limit=int(recon.get("rate_limit", cfg.recon.rate_limit)),
    )

    for handle, body in (data.get("programs") or {}).items():
        if not isinstance(body, dict):
            continue
        cfg.programs[handle] = ProgramOverride(
            requests_per_second=body.get("requests_per_second"),
            max_submissions_per_day=body.get("max_submissions_per_day"),
            notes=str(body.get("notes", "")),
        )

    if os.environ.get("H1_USERNAME"):
        cfg.username = os.environ["H1_USERNAME"]
    if os.environ.get("H1_TOKEN"):
        cfg.token = os.environ["H1_TOKEN"]
    if os.environ.get("H1_BASE_URL"):
        cfg.base_url = os.environ["H1_BASE_URL"]
    if os.environ.get("H1_DB"):
        cfg.db_path = os.environ["H1_DB"]
    if os.environ.get("CAPSOLVER_KEY"):
        cfg.capsolver_key = os.environ["CAPSOLVER_KEY"]
    if os.environ.get("H1_DRY_RUN"):
        cfg.safety.dry_run = _bool(os.environ["H1_DRY_RUN"])

    return cfg
