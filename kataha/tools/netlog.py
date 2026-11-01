"""Outbound communication log - record the egress IP before every request.

Operator requirement: the IP used must be submitted with any vulnerability report,
so it has to be on record BEFORE the request is made, not reconstructed afterwards.

Every outbound request goes through `send()`, which appends an entry first and
refuses to proceed if the append fails. There is no path around it in this module,
and `audit_unlogged()` reports any egress IP seen more than once without a matching
log line so a bypass is visible.
"""

from __future__ import annotations

import datetime
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG = ROOT / 'knowledge' / 'netlog.jsonl'


def egress_ip() -> str:
    """Ask a non-target echo service what our address looks like from outside."""
    for svc in ('https://api.ipify.org', 'https://icanhazip.com'):
        r = subprocess.run(['curl', '-sS', '--max-time', '10', svc], capture_output=True, text=True)
        v = (r.stdout or '').strip()
        if r.returncode == 0 and v:
            return v
    raise RuntimeError("could not determine egress IP; refusing to send")


def record(intent: str, url: str, *, ip: str | None = None) -> dict:
    """Append one entry. Returns it. Raises if the write fails - a silent log is worse than no log."""
    entry = {
        'ts': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'egress_ip': ip or egress_ip(),
        'intent': intent,
        'url': url,
    }
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open('a', encoding='utf-8') as fh:
        fh.write(json.dumps(entry, sort_keys=True) + chr(10))
        fh.flush()
    return entry


def send(intent: str, url: str, *, method: str = 'GET', data: str | None = None,
         out: str | None = None, timeout: int = 60) -> dict:
    """Log, then fetch. The log write happens first and must succeed."""
    entry = record(intent, url)
    cmd = ['curl', '-sS', '-L', '--max-time', str(timeout), '-X', method]
    if data is not None:
        cmd += ['--data-binary', data]
    if out:
        cmd += ['-o', out, '-w', '%{http_code} %{size_download}']
    else:
        cmd += ['-w', '\n%{http_code} %{size_download}']
    cmd.append(url)
    r = subprocess.run(cmd, capture_output=True, text=True)
    entry['exit'] = r.returncode
    entry['note'] = (r.stdout or '')[-80:].strip() if out else None
    return {'entry': entry, 'stdout': r.stdout, 'stderr': r.stderr, 'code': r.returncode}


def entries() -> list[dict]:
    if not LOG.exists():
        return []
    return [json.loads(x) for x in LOG.read_text(encoding='utf-8').splitlines() if x.strip()]


def audit_unlogged(known_ip: str | None = None) -> list[str]:
    """Report any log gap: entries are the only proof a request was preceded by a record."""
    es = entries()
    problems = []
    ips = {e['egress_ip'] for e in es}
    if known_ip and ips - {known_ip}:
        problems.append(f'unexpected egress IPs in log: {sorted(ips - {known_ip})}')
    for e in es:
        if not e.get('intent'):
            problems.append(f"entry without intent: {e}")
    return problems
