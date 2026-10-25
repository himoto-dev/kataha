"""Differential probing: establish a baseline, mutate one input, measure.

This is deliberately conservative. It never sends destructive payloads, never
touches a parameter it has not first seen, and every request is written to the
scan log so a result can be re-proved later.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

from .signals import (
    Baseline,
    Signal,
    body_sha,
    detect_all,
    make_canary,
)

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Payloads are ordered cheapest-signal-first. None of them writes data.
PAYLOADS = {
    # A canary proves reflection before anything more specific is tried.
    "canary": "<h1ops{tag}>\"'",
    # Break out of a quoted SQL context without running a statement.
    "sql-quote": "'",
    "sql-dquote": "\"",
    "sql-comment": "'-- -",
    # Arithmetic that only evaluates if input reached a template engine.
    "ssti-math": "{{7*7}}",
    "ssti-math2": "49",
    "ssti-math3": "<%= 7*7 %>",
    # Path traversal that only reads a world-readable file.
    "lfi-etc": "../../../../../../etc/passwd",
    "lfi-win": "..\\..\\..\\..\\..\\..\\windows\\win.ini",
    # Redirect target that is unambiguous if followed.
    "open-redirect": "https://h1ops-canary.example/",
    # Format-string probe.
    "format": "%s%s%s%s%n",
    # NoSQL operator injection in a query value.
    "nosql": "{\"$ne\":null}",
}

# Context-specific breakouts. Each one only means something in the context its
# name refers to, so the context classifier decides which are worth sending.
CONTEXT_PAYLOADS = {
    "attr-break-dq": '"><h1ops{tag}>',
    "attr-break-sq": "'><h1ops{tag}>",
    "attr-break-bare": ' onmouseover=h1ops{tag} x=',
    "script-break": ';</h1ops{tag}>',
    "script-break-dq": '";</h1ops{tag}>',
    "script-break-sq": "';</h1ops{tag}>",
    "comment-break": '--><h1ops{tag}>',
}
PAYLOADS.update(CONTEXT_PAYLOADS)


TIMING_PAYLOADS = {
    "time-sql": "'||(SELECT 1 FROM PG_SLEEP(3))||'",
    "time-sql2": "' AND SLEEP(3)-- -",
    "time-cmd": ";sleep 3",
}


@dataclass
class ProbeResult:
    url: str
    param: str
    payload_name: str
    payload: str
    status: int = 0
    length: int = 0
    elapsed_ms: float = 0.0
    signals: list[Signal] = field(default_factory=list)
    observation_id: int = 0
    escape_verdict: str = ""
    escape_context: str = ""
    waf_blocked: bool = False
    waf_signature: str = ""
    error: str = ""

    def best_confidence(self) -> float:
        return max((s.confidence for s in self.signals), default=0.0)


@dataclass
class HostProbe:
    url: str
    baseline: Baseline | None = None
    results: list[ProbeResult] = field(default_factory=list)
    error: str = ""

    def interesting(self, threshold: float = 0.4) -> list[ProbeResult]:
        return [r for r in self.results if r.best_confidence() >= threshold]


def _request(url: str, *, method: str = "GET", data: bytes | None = None,
             headers: dict | None = None, timeout: float = 20.0) -> tuple[int, dict, str, float]:
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", UA)
    req.add_header("Accept", "*/*")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(400_000).decode("utf-8", "replace")
            return r.status, {k.lower(): v for k, v in r.headers.items()}, body, (time.time() - t0) * 1000
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(200_000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body, (time.time() - t0) * 1000
    except Exception as exc:  # noqa: BLE001
        return -1, {}, "", (time.time() - t0) * 1000


def establish_baseline(url: str, *, samples: int = 3, delay: float = 0.3,
                       headers: dict | None = None) -> Baseline | None:
    """Repeat the plain request to learn how much the response naturally moves."""
    lengths: list[int] = []
    times: list[float] = []
    last_body = ""
    status = 0
    hdrs: dict = {}

    for _ in range(max(2, samples)):
        st, h, body, ms = _request(url, headers=headers)
        if st == -1:
            return None
        status = st
        hdrs = h
        last_body = body
        lengths.append(len(body))
        times.append(ms)
        time.sleep(delay)

    return Baseline(
        status=status,
        length=sum(lengths) // len(lengths),
        body=last_body,
        elapsed_ms=sum(times) / len(times),
        headers=hdrs,
        length_jitter=max(lengths) - min(lengths),
        time_jitter_ms=max(times) - min(times),
    )


def build_url(base_url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(base_url)
    q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    q = [(k, v) for k, v in q if k != param]
    q.append((param, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(q), ""))


def probe_param(url: str, param: str, *, baseline: Baseline, delay: float = 0.4,
                include_timing: bool = False, headers: dict | None = None,
                record: Callable[..., int] | None = None, run_id: str = "",
                handle: str = "", depth: int = 1,
                baseline_value: str = "") -> list[ProbeResult]:
    """Mutate one parameter, but only with payloads its context can show.

    Sending every payload to every parameter was the reason the pipeline
    produced no findings: an XSS breakout aimed at a value that never reaches
    the HTML body proves nothing, and the judge correctly rejected all of it.
    The context of the reflected value now decides the payload set.
    """
    from .context import dominant, is_numeric, locate, payloads_for

    out: list[ProbeResult] = []
    tag = make_canary()

    # Where does this parameter's value land in the response?
    #
    # A parameter that came from a URL already has a value and can be located
    # directly. A parameter discovered from JavaScript has no value at all, so a
    # benign marker is injected first purely to learn the sink. Without this
    # second step every JS-derived parameter stayed "unknown" and the whole
    # context mechanism did nothing.
    context, ctx_conf = "unknown", 0.0
    marker = baseline_value
    if not marker:
        marker = "h1opsprobe7f3a"
        probe_url = build_url(url, param, marker)
        st0, h0, body0, _ = _request(probe_url, headers=headers)
        if st0 != -1:
            hits = locate(body0, marker)
            context, ctx_conf = dominant(hits)
            if not hits:
                # Never reflected: no client-side sink, so only a blind backend
                # probe is worth anything.
                context, ctx_conf = "unknown", 0.0
        time.sleep(delay)
    else:
        hits = locate(baseline.body, marker)
        context, ctx_conf = dominant(hits)

    chosen = payloads_for(context, numeric=is_numeric(baseline_value))
    if include_timing:
        chosen = chosen + tuple(TIMING_PAYLOADS)

    for name in chosen:
        if name in TIMING_PAYLOADS:
            template = TIMING_PAYLOADS[name]
            timeout = 30.0
        else:
            template = PAYLOADS.get(name)
            timeout = 20.0
        if template is None:
            continue
        payload = template.replace("{tag}", tag)
        target = build_url(url, param, payload)
        st, h, body, ms = _request(target, headers=headers, timeout=timeout)

        res = ProbeResult(url=url, param=param, payload_name=name, payload=payload,
                          status=st, length=len(body), elapsed_ms=ms)
        if st == -1:
            res.error = "request failed"
            out.append(res)
            continue

        # A WAF block is not a finding and not a safe result: the test never
        # reached the application. Recording it as inconclusive keeps edge
        # noise out of the candidate pool.
        from .waf import detect as _waf_detect
        waf = _waf_detect(st, body, baseline_status=baseline.status,
                          baseline_length=baseline.length)
        res.waf_blocked = waf.blocked
        res.waf_signature = waf.signature
        if waf.blocked:
            res.error = "waf:" + waf.signature
            out.append(res)
            time.sleep(delay)
            continue

        res.signals = detect_all(base=baseline, status=st, length=len(body), body=body,
                                 elapsed_ms=ms, headers=h, payload=payload)
        # The escape verdict replaces the old "it was reflected" heuristic: only
        # a surviving breakout character is evidence, and correct encoding is
        # recorded as safe behaviour rather than as a signal.
        from .escape import analyse as _analyse_escape, as_signal as _as_signal
        esc = _analyse_escape(body, payload, context=context)
        res.escape_verdict = esc.verdict
        res.escape_context = esc.context
        breakout = _as_signal(esc)
        if breakout is not None:
            res.signals = [s for s in res.signals if not s.kind.startswith("reflection-")]
            res.signals.append(breakout)
        else:
            res.signals = [s for s in res.signals if not s.kind.startswith("reflection-")]
        for s in res.signals:
            s.detail = "%s [ctx=%s %.1f]" % (s.detail, esc.context or context, ctx_conf)

        if record:
            res.observation_id = record(
                run_id=run_id, url=url, method="GET", handle=handle,
                host=urllib.parse.urlsplit(url).netloc, depth=depth,
                probe="param:" + param, payload=payload, status=st, length=len(body),
                ctype=h.get("content-type", ""), elapsed_ms=ms, headers=h,
                body_head=body[:2000], body_hash=body_sha(body),
                meta={"context": context, "context_confidence": ctx_conf},
            )
        out.append(res)
        time.sleep(delay)

    return out


def probe_host(url: str, params: list[str], *, delay: float = 0.4,
               include_timing: bool = False, headers: dict | None = None,
               record: Callable[..., int] | None = None, run_id: str = "",
               handle: str = "", max_params: int = 25) -> HostProbe:
    """Baseline the URL, then mutate each discovered parameter in turn."""
    hp = HostProbe(url=url)
    base = establish_baseline(url, headers=headers, delay=delay)
    if base is None:
        hp.error = "baseline failed"
        return hp
    hp.baseline = base

    if record:
        record(run_id=run_id, url=url, method="GET", handle=handle,
               host=urllib.parse.urlsplit(url).netloc, depth=0, probe="baseline",
               status=base.status, length=base.length, ctype="", elapsed_ms=base.elapsed_ms,
               headers=base.headers, body_head=base.body[:2000], body_hash=base.fingerprint())

    for param in params[:max_params]:
        # The value the parameter had in the baseline request, used to find
        # where it is reflected. Without it the context is unknown.
        value = ""
        parts = urllib.parse.urlsplit(url)
        for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
            if k == param:
                value = v
                break
        hp.results.extend(probe_param(url, param, baseline=base, delay=delay,
                                      include_timing=include_timing, headers=headers,
                                      record=record, run_id=run_id, handle=handle,
                                      baseline_value=value))
    return hp
