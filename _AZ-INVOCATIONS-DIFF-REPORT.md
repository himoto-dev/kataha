# REPORT — patch diff of azure-ai-agentserver-invocations, consecutive stable releases

**Refutation condition, stated first.** This method yields nothing if no diff adds or tightens a check.
It does not fire: 1.1.0→1.2.0 adds eight validators, caps and redactions. So the result is a hit list — but
every hit lands inside MSRC.md's $0 filter, so the round yields **notes, not candidates**.

## 1. Versions compared and counts

Wheels pulled from **pypi.org only** (no Microsoft/Azure endpoint contacted), extracted on the lab at
`~/az/versions/invocations`: 1.0.0 (22,974 B), 1.1.0 (48,170 B), 1.2.0 (59,808 B). 1.3.0b1 is a prerelease, excluded.

- **1.0.0 → 1.1.0** — 2 files edited (`_invocation.py` 5 hunks, +33/−20; `_version.py` 1 hunk) plus a new
  `voice/` package (5 files, 2,878 lines). **Zero validation added**: the edit only extracts
  `_platform_context_from_request()` and wires it into the GET path.
- **1.1.0 → 1.2.0** — 11 common `.py` files, **46 hunks**, 6 with content change (+630/−114), 2 new files
  (`_tracing.py` 335, `_turn.py` 375). Byte-identical (`cmp`): `_codec.py`, `_models.py`, `_invocation_ws.py`,
  `_sse.py`, `__init__.py`.

## 2. Change table (1.1.0 → 1.2.0)

| change | before | after | sec? |
|---|---|---|---|
| sensitive-data default | core `_base.py:260` `os.environ.get("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT", "true")` | `_voice_host.py:152` `del enable_sensitive_data` … `os.environ.get(..., "false")`; opt-in `in {"1","true"}` | **yes** |
| baggage parsing | `_voice_host.py:143` `context = extract(carrier=raw_headers, getter=_VOICE_HEADER_GETTER)` — any key, any length | 5-key allow-list `:134`, 8192-B cap `:261`, ≤180 members, single value, `;` rejected, strict percent-decode `:246` | **yes** |
| tracestate | passed through, joined | `_has_valid_tracestate` `:295`: 512-B cap, ≤32 members, per-member regex, dup-key reject, header stripped when invalid | **yes** |
| `x-request-id` pick | `next((value for value in request_ids if value), None)` | `request_ids[0] if len(request_ids) == 1 else None` + `_is_valid_voice_correlation_id` | **yes** |
| error logging | `logger.error("... for session %s", session_id, exc_info=handler_error)` (`:533,538,543,568,870,875`) | `logger.error("Voice WebSocket handler failed")` — no id, no traceback (`:881-918,1300,1305`) | **yes** |
| close code from handler exception | `return int(exc.code) if exc.code else CLOSE_NORMAL, None` | `CLOSE_INTERNAL_ERROR, exc` unless transport-originated | **yes** |
| close frame after disconnect | `async with send_lock: await send(message)` | early-return if `_VOICE_DISCONNECT_EVENT_SCOPE_KEY` in scope (`_session.py:247`) | **yes** |
| `protocol_version` → span attr | unvalidated | gated by `_VOICE_PROTOCOL_VERSION` `^[0-9]{1,3}(\.[0-9]{1,3}){1,2}$` | marginal |
| `_sanitize_id` | `fallback: str` required | `fallback: str \| None = None`, UUID generated lazily | no |
| close-code classification | none | `_classify_websocket_close_code` `_constants.py:47` | no (observability) |

## 3. Hits

1. **`voice/_voice_host.py:152` — sensitive content exported by default.** Before, a Voice host inherited
   `AgentServerHost.__init__`'s callback with `enable_sensitive_data=True` whenever the env var was unset
   (verified: core `_base.py:260,234`). After, Voice ignores the inherited flag and requires explicit opt-in.
   *Class: private prompt/transcript data in telemetry — CWE-359/532. The only hit not on the $0 list.*
2. **`voice/_voice_host.py:256` — unvalidated client `baggage`.** *Class: telemetry/log injection and
   unbounded allocation — CWE-20/117/770.*
3. **`voice/_voice_host.py:295` — unvalidated `tracestate`.** *Class: header injection, duplicate-key ambiguity.*
4. **`voice/_voice_host.py:355` — duplicate-header ambiguity on `x-request-id`.** *Class: smuggling-style
   "first value wins" → strict single-value.*
5. **`voice/_voice_host.py:881-918` — stack traces and session ids removed from logs.** *Class: CWE-209/532 —
   **explicitly a $0 exclusion** ("stack trace exposure").*
6. **`voice/_voice_host.py:993` — reserved close codes 1005/1006/1015 no longer echoed** from an application
   `WebSocketDisconnect`. *Class: protocol-violating value reflected from an exception.*
7. **`voice/_session.py:247` — close frame suppressed after disconnect recorded.** *Class: send-after-close.*
8. **`voice/_voice_host.py:1302` — `protocol_version` regex-gated before becoming a span attribute.**

## 4. Binary / audio payload sizing (item 4)

**Unchanged in both diffs.** `_codec.py` and `_models.py` are byte-identical 1.1.0→1.2.0.
`MAX_FRAME_BYTES = 1_048_576` (`_codec.py:46`) is enforced at decode (`_codec.py:333,427`) and mirrored to
aiohttp at `_voice_host.py:1320` in **both** versions; non-text frames still close 1003. No sizing, buffering or
decoding change to report.

## 5. Changelogs (item 5)

No CHANGELOG ships in any wheel (dist-info = `licenses/`, `METADATA`, `RECORD`, `top_level.txt`, `WHEEL`);
METADATA's description is the README. Keyword counts across all three METADATA files: **CVE 0, security 0,
validate 0, sanitize 0, escape 0, redact 0**.

## Verdict

The 1.1.0→1.2.0 diff is a genuine hardening release — eight added or tightened checks, one of them a privacy
default flip — but all of it is client-side SDK hygiene whose ceiling is a hardening note under MSRC.md rule 4,
with hit 5 excluded outright by the $0 filter.
