"""Active verification pass over unverified API paths found by the passive scan."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from .apiverify import is_spa_fallback, is_third_party, probe_api

FLAGS = Path("runs/global/flags.jsonl")
VERIFIED = Path("runs/global/api-verified.jsonl")
SUMMARY = Path("runs/global/api-verify-summary.json")


@dataclass
class VerifyResult:
    probed: int = 0
    json_hits: int = 0
    spa: int = 0
    not200: int = 0
    other: int = 0
    errors: int = 0
    third_party: int = 0
    started: float = field(default_factory=time.time)
    finished: float = 0.0

    def as_dict(self) -> dict:
        return {
            "probed": self.probed,
            "json": self.json_hits,
            "spa_fallback": self.spa,
            "not_200": self.not200,
            "other": self.other,
            "errors": self.errors,
            "third_party_skipped": self.third_party,
            "duration_s": round(self.finished - self.started, 1),
        }


def _load_pending(path: Path) -> list[dict]:
    rows: list[dict] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _already_verified() -> set[str]:
    done: set[str] = set()
    if VERIFIED.exists():
        for line in VERIFIED.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                done.add(json.loads(line)["key"])
            except (json.JSONDecodeError, KeyError):
                continue
    return done


def verify_pending(*, delay: float = 0.25, limit: int | None = None) -> VerifyResult:
    """Probe every api-paths-unverified flag once, recording only real JSON."""
    result = VerifyResult()
    pending = [f for f in _load_pending(FLAGS) if f.get("reason") == "api-paths-unverified"]
    done = _already_verified()
    VERIFIED.parent.mkdir(parents=True, exist_ok=True)

    with open(VERIFIED, "a", encoding="utf-8") as out:
        for flag in pending:
            host = flag["host"].replace("https://", "").split("/")[0].lower()
            for path in (flag.get("detail") or "").split(","):
                path = path.strip()
                if not path.startswith("/") or path.startswith("//"):
                    continue
                key = "%s|%s|%s" % (flag.get("handle", ""), host, path)
                if key in done:
                    continue
                if is_third_party(host):
                    result.third_party += 1
                    continue
                if limit is not None and result.probed >= limit:
                    break

                probe = probe_api(flag.get("handle", ""), host, path)
                result.probed += 1
                if probe.verdict == "json":
                    result.json_hits += 1
                    row = probe.as_dict()
                    row["key"] = key
                    row["ts"] = time.time()
                    out.write(json.dumps(row, ensure_ascii=False) + "\n")
                elif probe.verdict == "spa-fallback":
                    result.spa += 1
                elif probe.verdict == "not-200":
                    result.not200 += 1
                elif probe.verdict == "error":
                    result.errors += 1
                else:
                    result.other += 1
                done.add(key)
                time.sleep(delay)

    result.finished = time.time()
    SUMMARY.write_text(json.dumps(result.as_dict(), indent=2), encoding="utf-8")
    return result


def json_endpoints() -> list[dict]:
    rows: list[dict] = []
    if not VERIFIED.exists():
        return rows
    for line in VERIFIED.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows
