# Models and subagents

Configured 2026-10-28. This file is the durable record of what is registered, why each model
exists, and how to delegate to it.

## Registered on the A6API provider

| model id | characteristic | when to use it |
|---|---|---|
| `deepseek-v4.1-flash-1017` | reasoning tiers, 1M context, the default | ordinary work: reading code, running measurements, writing |
| `deepseek-v4-flash-vision-exp` | **vision** | screenshots, rendered pages, image-based evidence, anything where seeing is the measurement |
| `gpt-6.1-sol` | **reasoning-heavy** | multi-step proofs, adversarial reasoning, review of a claim before it is submitted |
| `kimi-k3.1-pro` | **large-context recall** | whole-repository questions, long transcripts, "where in these 39k lines" |

All four verified with a live chat completion on 2026-10-28 (each answered `ready`).

## Verified live

All four delegation tools exist and start after the harness restart of 2026-10-28:

```text
subagent           function
subagent_fork      function
subagent_sol       function     <- gpt-6.1-sol
subagent_kimi      function     <- kimi-k3.1-pro
subagent_vision    function     <- deepseek-v4-flash-vision-exp
```

Two things were needed to get there, both worth remembering:

1. **A new plugin must go inside an `insert:` list**, not as a top-level entry. A top-level
   `- id: tool-subagent-sol` was silently ignored by the loader even though the YAML was valid.
   `- insert:\n    - id: ...` works.
2. **Every delegation call requires `description`** as well as `prompt`; omitting it fails with
   `missing required property "description"`.

A delegation returns `{"kind":"activation","subagentId":"..."}` immediately — it is asynchronous.
The result arrives later as a message; it is not the return value of the tool call.

**A6API exposed 150 models** when queried, including `claude-opus-5-5`, `gemini-3-pro-preview`
and others. Only the four above are registered, because an unregistered model is one the runtime
cannot route and an editor cannot reason about.

## Delegation

`@deepseek-ai/dsh-tool-subagent` is mounted **once per model**, each with its own tool name and a
fixed route. The caller picks a capability by name rather than passing a model string:

| tool | route |
|---|---|
| `subagent` | model selectable by the model itself (`modelSelectionSettings: true`) |
| `subagent_vision` | `deepseek-v4-flash-vision-exp` |
| `subagent_sol` | `gpt-6.1-sol`, reasoningEffort high |
| `subagent_kimi` | `kimi-k3.1-pro` |

```yaml
- id: tool-subagent-sol
  name: "@deepseek-ai/dsh-tool-subagent"
  config:
    provider: spawn
    toolName: subagent_sol
    agentOptions:
      provider: a6api
      model: gpt-6.1-sol
      reasoningEffort: high
```

A second provider, `fork`, exists and omits model selection on purpose: a fork inherits the
parent's route so its history stays eligible for KV-cache reuse.

## How to choose

| the work is | delegate to |
|---|---|
| "what does this screenshot show" | `subagent_vision` |
| "is this proof correct", "what am I missing", a claim about to be submitted | `subagent_sol` |
| "find every place in this repo that", a 100k-line question | `subagent_kimi` |
| everything else | do it directly, or `subagent` |

**Delegation is not free and not always better.** A subagent gets a fresh context, cannot see this
conversation unless the provider says it does, and its answer still has to be verified here. Use it
where its characteristic is the point — vision, reasoning, recall — not to move work off the
critical path.

## Where the configuration lives

```text
C:\Users\IH\.dsh\profiles\desktop\cordis.patch.yml   profile layer: models + 4 subagent tools
C:\Users\IH\.dsh\cordis.patch.yml                     global layer: models (patched 2026-10-28)
```

The profile layer is applied after the bundle layers and after the global patch, so it wins. The
global layer previously held a model entry with an empty `id` and `name`; that entry was replaced
by the three new models rather than left in place.

Backups before the change: `cordis.patch.yml.bak-models-20261028` in both directories.

## 2026-10-28: opus を subagent として使えないと判明

| モデル | `delegate.ask`（素の chat） | spawn（DSH エージェント） |
|---|---|---|
| deepseek-v4.1-flash-1017 | OK | **OK**（`subagent_lcs`） |
| gpt-6.1-sol | OK | **OK**（`subagent_sol`） |
| kimi-k3.1-pro | OK | **OK**（`subagent_kimi`） |
| **claude-opus-5-5** | **OK** | **失敗（3回、閉じメッセージ無し）** |

**`tool-subagent-opus` は両方のパッチ層から削除済み。** `delegate.ROLES` には `opus` を追加したので、
**ツールを持たない助言役としては `ask('opus', ...)` で使える** — コードを渡して重い推論だけさせる用途。
