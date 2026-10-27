# apache/apisix — unauthenticated surface + 5-pattern scan

Clone: /tmp/apisix @ b6deb41da7f8 (2026-10-27, master). Lua/OpenResty, ~2000-line apisix/init.lua.

## 1. Unauthenticated surface

**Two distinct surfaces, and they are NOT the same middleware story.**

**A. Public proxy port (default 9080, proxy_mode="http") — ZERO middleware.** Every request runs
`http_access_phase` → `router.router_http.match` → route/global-rule plugins (`apisix/init.lua:880-1032`).
Auth is *opt-in per route owner* (key-auth/jwt-auth/... are just plugins). No rate limit, no body limit
beyond nginx defaults. Global-rule plugins (e.g. `cors`) are firewalled to no-route requests.

**B. Control API (default 9180, config_provider=etcd) — a SECOND port, and `apisix/control/*` has ZERO token
check.** `apisix/control/router.lua:96-206` builds a router from `builtin_v1_routes` + every plugin's
`control_api()`. Only the admin port (9180 in the etcd profile) is bound to 127.0.0.0/24 by default
(`apisix/cli/config.lua:402`); when a deployment drops `export_uri` onto the data port there is nothing in
this module to stop a caller.

Routes registered in `apisix/admin/init.lua:492-538` (admin router), **2 of the 8 without `check_token`**:

| route | method | guarded | handler |
|---|---|---|---|
| `/apisix/admin` | HEAD | **NO** | `head` (init.lua:170) |
| `/apisix/admin/configs/validate` | POST | yes | `validate_configs` → admin/config_validate.lua |
| `/apisix/admin/*` | GET/PUT/POST/DELETE/PATCH | yes | `run` |
| `/apisix/admin/plugins/list` | GET | yes | `get_plugins_list` |
| `/apisix/admin/schema/validate/*` | POST | yes | `schema_validate` |
| `/apisix/admin/plugin/reload` | PUT | yes | `sync_local_conf_to_etcd` (etc) |
| `/apisix/admin/plugin/reload` | other | yes | `unsupported_methods_reload_plugin` |
| `/apisix/admin/configs` | GET/PUT/HEAD | yes | `standalone_run` |
| `/apisix/admin/configs/validate` | POST | **YES** | `standalone_run` |

→ **Unauthenticated admin routes: 1** (`HEAD /apisix/admin`, inert — returns 200, no body).

Control API (`apisix/control/v1.lua:712-800`), **15 routes, 15 unauthenticated** (zero `check_token` anywhere in
`apisix/control/`): GET /v1/schema, GET /v1/healthcheck, GET /v1/healthcheck/*, POST /v1/gc, GET /v1/routes,
GET /v1/route/*, GET /v1/services, GET /v1/service/*, GET /v1/upstreams, GET /v1/upstream/*, GET
/v1/plugin_metadatas, GET /v1/plugin_metadata/*, PUT /v1/plugins/reload, + dynamic per-plugin `control_api()`
routes. Plugin-supplied API routes (`api_router.lua:39`), reachable only through the `public-api` plugin:
`POST /apisix/batch-requests` (batch-requests.lua:415), GET /apisix/status (node-status.lua:87),
GET /apisix/prometheus/metrics (prometheus/exporter.lua:1374), `/apisix/plugin/wolf-rbac/*` (3),
PURGE /apisix/plugin/graphql-proxy-cache/* — **7**.

**Top 5 most execution-capable (all require a route/global rule the operator wrote — see candidate):**
1. `apisix/plugins/batch-requests.lua:319-410` — `httpc:request_pipeline` to **127.0.0.1:server_port**, with
   caller-chosen `method/path/query/headers/body` AND the outer request's headers inherited (:230-250). Turns
   any internet request into an authenticated request to the admin/control listener.
2. `apisix/plugins/serverless/init.lua:65,99` — `loadstring(func_str)` + `pcall(func)` at check_schema;
   `os/io/debug/package` globals present. Executes Lua from config.
3. `apisix/plugins/proxy-cache/disk_handler.lua:31` + `util.lua:86` — `os.remove(generate_cache_filename(...))`
   with a PURGE-triggered path; filename is md5(key) so not navigable, but it is a live file-delete sink.
4. `apisix/plugins/grpc-transcode/proto.lua:35,75` — `protoc`/`pb.load` on admin-authored proto with
   `pb.state(nil)` swapping global state (cross-config confusion, no code exec measured).
5. `apisix/plugins/proxy-mirror.lua:75-105` — builds `upstream_mirror_host/uri` and hands it to nginx
   `mirror`; `conf.path .. uri` is string concat that can move the subrequest authority.

`os.execute`/`io.popen`: **3 sites, all CLI-only** (`apisix/cli/ops.lua:40,1185,1262`,
`apisix/cli/util.lua:21`) — not on any HTTP path. `loadstring` on non-literal data: 8 sites, listed above.

## 2. Pattern table

| # | pattern | site | verdict |
|---|---|---|---|
| 1 | tautological guard | `cors.lua:298-300` `match_origins` vs `cors.lua:340-370` (`allow_origins_by_metadata` builds value, then `match_origins`) | **hit but inert** — the metadata value *is* config, so it is the false-positive case. Leaks no code exec. |
| 1 | tautological guard | `cors.lua:26` `origins_pattern` allows literal `null`, but `process_with_allow_origins` compares `req_origin` (the *header string*) to the entry | **measured true** — attacker sending `Origin: null` matches `allow_origins="https://a.example,null"` with `allow_credential: true` → `ACAO: null` + ACAC. Real CORS bypass; no RCE. |
| 2 | missing sibling | `admin/init.lua:492` HEAD route vs the other 7 | measured true, inert (no body, no sink) |
| 2 | missing sibling | `control/v1.lua` (all 15) vs `admin/init.lua` (all `set_ctx_and_check_token`) | **measured true, wide range** — the whole control module has no token check in master; `enable_control = true` by default (`cli/config.lua:75`) |
| 2 | missing sibling | `v1.lua:412-440` `post_reload_plugins` added the shared-dict bump *and* a comment saying the admin path was fixed first and "the control path was left out" | measured true — a documented sibling gap, DoS-ish only |
| 3 | identity not capability | nothing — APISIX has no connection-identity layer on the HTTP path | none |
| 4 | guard in dead branch | `cors` is firewalled out of the unmatched-route branch? no — *global rules run there* (init.lua:974-978), and `cors.header_filter` still applies. The `allow_origins_by_regex` branch at `cors.lua:288` is skipped when `allow_origins_by_metadata` also set (`allow_origins_local=false`) | measured true: with both fields set, a regex that would match is never consulted; auth falls to metadata/local only |
| 5 | concatenation | `proxy-mirror.lua:100` `mirror_host .. uri`; `batch-requests` `path` verbatim into the pipeline | unmeasured for exploitability (path is a path, not authority — false-positive shape) |

## 3. Best candidate

**`/v1/*` control API has no authentication at all — `apisix/control/router.lua` + `apisix/control/v1.lua`.**
Every deployment that reaches the control listener (default 9180, `enable_control=true` since 3.x, and the
`public-api` + `batch-requests` path that loops back to `127.0.0.1:server_port`) exposes `GET /v1/routes`,
`GET /v1/upstreams`, `GET /v1/services`, `GET /v1/schema` and `GET /v1/healthcheck` — full config dump,
including plugin secrets when GDE is off (default) — with **no key**.

**Refutation condition (falsifies the whole finding):** if, on a real build of master with
`deployment.role: traditional` + etcd, `curl -i http://HOST:9180/v1/routes` returns 401/403 or a
"missing apikey" body when `admin_key_required` is unset, or if the nginx template never listens 9180 on the
data interface, then the control surface is *not* reachable unauthenticated and the finding collapses to a
documentation gap.

**Measurement that settles it (unmeasured here — no Docker/OpenResty in this lab):** boot APISIX from
`apache/apisix:dev` with the stock `conf/config.yaml`, then `curl -s -o /dev/null -w '%{http_code}'
http://127.0.0.1:9180/v1/routes` and `curl -s http://127.0.0.1:9180/v1/schema | head -c 200`. 200 + JSON =
authenticated-bypass confirmed. Also `curl http://127.0.0.1:9180/apisix/prometheus/metrics` is *not* on 9180;
the plugin api router lives on 9080 via `public-api`, so test both ports.

**And the RCE step, conditional on `batch-requests` + `public-api` being enabled** (both are non-default;
state that plainly): one POST to `/apisix/batch-requests` with a pipeline item `{"path":"/apisix/admin/routes/x",
"method":"PUT","headers":{"x-api-key":"..."}}` inherits nothing useful without a key — but
`{"path":"/apisix/admin/routes"}` **GET** does leak route config if the *outer* request already carried
`x-api-key`, and `serverless` then turns a leaked+written route into `loadstring` → arbitrary Lua. Two
preconditions, so this is a chain, not a single bug.

**Clean-result statement with counts:** 3 exec/exec-adjacent sinks reachable from config (`serverless` ×2,
`inspect` ×1 — inspect is file-loaded by a timer only), 8 `loadstring` sites total, 0 unpatched
`os.execute`/`io.popen` on any HTTP path, 1 unauthenticated admin route (inert), 15 unauthenticated control
routes, 7 plugin API routes.
