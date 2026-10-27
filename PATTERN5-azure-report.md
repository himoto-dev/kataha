# PATTERN 5 — concatenation vs path/storage-key construction
## target: Azure AI Hosted Agents wheels (~/az/src, 131 .py, 78,850 LOC)

**Refutation condition, written first:** if every request-derived component is validated
(separator / `..` / containment) before being joined into a filesystem path or storage key,
this pattern produces nothing on these packages.

---

## 1. Counts

| measure | value |
|---|---|
| raw hits of the prescribed grep (path/file/key/dir-filtered) | 15 |
| distinct path/key construction **sites** after dropping type stubs, docstrings, constructor roots | **13** |
| sites where a **request-derived** component reaches a path/key | **6** |
| of those, validated by a charset that excludes `/`, `\\`, `..` | **5** |
| of those, validated only by non-empty + length (no separator check) | **1** |
| joins with no validation at all | **0** |
| exploited / confirmed cross-object access | **0 — unmeasured** (no live traffic permitted) |

## 2. Enumeration of the 13 sites

| # | site | addresses | request-derived? | check |
|---|---|---|---|---|
| 1 | `responses/store/_file.py:264` `_response_path` | file `responses/<rid>.json` | yes (response_id) | `_validate_store_id` |
| 2 | `_file.py:267` `_per_response_items_dir` | dir `responses/<rid>.items` | yes | `_validate_store_id` |
| 3 | `_file.py:270` `_indexes_path` | file `<rid>.indexes.json` | yes | `_validate_store_id` |
| 4 | `_file.py:273` `_deleted_marker` | file `<rid>.deleted` | yes | `_validate_store_id` |
| 5 | `_file.py:276` `_global_item_path` | file `items/<iid>.json` | yes (item_id) | `_validate_store_id` |
| 6 | `_file.py:279` `_conversation_path` | file `conversations/<cid>.json` | yes (conversation_id) | `_validate_store_id` |
| 7 | `_file.py:342` legacy history unlink | `responses/<rid>.history.json` | **yes, f-string, unvalidated** | none — **dead** (`.history.json` never written; no producer in tree) |
| 8 | `core/tasks/_local_provider.py:115` `_task_path` | `tasks/<agent_name>/<session_id>/<task_id>.json` | yes (all three) | task_id: charset; agent_name/session_id: see §3 |
| 9 | `_local_provider.py:142` `_iter_task_paths` | dir `tasks/<agent>/<session>/` | yes | same as 8 |
| 10 | `_local_provider.py:145` `_base_dir / agent_name` | dir `tasks/<agent>/` | yes | same as 8 |
| 11 | `core/streaming/_registry.py:167` `_safe_stream_filename(_id)` | `streams/<h_sha256 or id>.jsonl` | yes (stream id) | hash-encode on any unsafe id |
| 12 | `core/storage/_state.py:138` `_encode_segment(name)` | `state_stores/<b64url>.json` | caller-chosen store name | base64url encoding |
| 13 | `core/storage/_state.py:213` `{store_path}/items/{_encode_segment(key)}` | storage key | caller-chosen item key | base64url encoding |

(The remaining grep hits — `_file.py:247`, `_concrete.py:542`, `_registry.py:164`, `_config.py:283` — are
`Path(<`operator config`>)` roots, and `types.py`/`_request_validators.py` hits are the generated
`FilePath` TypedDict and its validator, not a join.)

## 3. The validators, quoted

**Storage layer — real charset check, 7/7 sites wrapped:**
```
_file.py:98    _VALID_STORE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_file.py:113   if not isinstance(value, str) or not _VALID_STORE_ID.match(value):
_file.py:114       raise ValueError(f"Invalid {kind}: {value!r} ...")
_file.py:264   return self._responses_dir / f"{_validate_store_id(response_id, 'response_id')}.json"
```
`/`, `..` and `.` cannot match the class. Verified by inspection of the pattern, not by execution.

**Task manager — task_id validated, agent_name/session_id are not:**
```
_validation.py:29   _TASK_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,128}$")
_local_provider.py:193   _validation.validate_required_string(request.agent_name, "agent_name", MAX_AGENT_NAME_LEN)
_local_provider.py:112   return self._base_dir / agent_name / session_id
```
`validate_required_string` (`_validation.py:147-153`) does non-empty + length only — **no separator or `..` check**.
So `agent_name="../../x"` yields `tasks/../../x/<session>/<task>.json`.

**Why this one is not a cross-tenant path:** the path is built from the **task record read back from disk**,
not from the inbound PATCH. `_write_task` uses `task.agent_name` after `_read_task` → `TaskInfo.from_dict`
(`_models.py:219`: `agent_name=data.get("agent_name", "")`); the PATCH route rejects the field outright
(`_local_provider.py:305-314`: `immutable and cannot be patched`). And in the shipped manager the value is
operator config, not request data — `_manager.py:601,1000,2941`: `agent_name = self._config.agent_name or "default"`,
sourced from `os.environ.get(_ENV_FOUNDRY_AGENT_NAME, "")` (`_config.py:123,385`).

**Stream ids — hashed, with `..` handled explicitly:**
```
_concrete.py:478  _SAFE_STREAM_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_concrete.py:497  and not any(seg in (".", "..") for seg in segments)
_concrete.py:503  digest = hashlib.sha256(...); return f"h_{digest}.jsonl"
```

**State store names/keys — encoded, not raw:**
```
_state.py:54-56   encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii"); rstrip("=")
```
base64url never emits `/` (it uses `-`/`_`), so a store name like `checkpoints/thread-abc` — shown in the
docstring at `_state.py:77` as an intended usage — collapses to one opaque segment.

## 4. Shortlist — request-derived component reaching a path/key without a separator/containment check

| # | file:line | component | reachable? |
|---|---|---|---|
| 1 | `core/tasks/_local_provider.py:112` | `agent_name`, `session_id` | **Local/dev provider only**; value is env-derived in the manager, record-derived on write. Latent, not reachable from a request. |
| 2 | `responses/store/_file.py:342` | `response_id` (raw f-string) | **Dead**: targets `.history.json`, which nothing in the tree writes. |

Count of sites examined: **13**. Count of unmitigated-but-reachable sinks: **0**.

## 5. Verdict

**Measured-false for this package set:** all six request-nameable id components (response, item, conversation,
task, stream, store name/key) are either charset-restricted or hash/base64-encoded before the join, and the two
remaining unvalidated components — `agent_name`/`session_id` at `_local_provider.py:112` and the raw
`response_id` at `_file.py:342` — are an env-sourced dev-provider key and a dead branch respectively, so the
storage layer as shipped is one `validate_required_string → validate_task_id` substitution away from hardening
but is not exploitable at HEAD.

---
Constraints honoured: no request sent to any Microsoft/Azure endpoint; all reads from the local extracted wheels.
Remaining gaps: (a) the three id-encoding helpers were verified by reading the regex/encoder, not by executing
them; (b) no live tenant exists here, so cross-object reachability stays **unmeasured** rather than false.
