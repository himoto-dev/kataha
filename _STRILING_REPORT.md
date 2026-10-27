# Stirling-PDF (commit 010fda9, tags through v3.2.2) — unauth surface + 5-pattern pass

## 1. Unauthenticated surface

Auth is **not per-route**. Two owning filters gate everything; both consult one allowlist,
`RequestUriUtils.isPublicAuthEndpoint` (app/common/.../util/RequestUriUtils.java:183-224):
`JwtAuthenticationFilter.java:76-127` (runs first) and `UserAuthenticationFilter.java:105-159`.
Everything not matching is 401. **/api/v1/** — the entire conversion surface — is not in it.**

**Allowlist classes (login enabled, the settings.yml default): 12**
| # | pattern | handler |
|---|---|---|
|1|`/login*` / `/auth/*` / `/oauth2*` / `/saml2*`|AuthController (10 routes, security/controller/api/AuthController.java)|
|2|`/api/v1/auth/{login,refresh,logout}`|same, :80 login|
|3|`/api/v1/proprietary/ui-data/login`, `/api/v1/ui-data/footer-info`|UIDataController|
|4|`/api/v1/invite/{validate,accept}`|`/invite/{uuid}` SPA|
|5|`/actuator/health`, `/health`, `/healthz`, `/liveness`, `/readiness`|actuator|
|6|`/api/v1/mobile-scanner/**`|**MobileScannerController — 7 handlers** (core/.../misc/MobileScannerController.java:44)|
|7|`/api/v1/webhooks/**`|**WebhookReceiverController — 1** (policy/webhook/WebhookReceiverController.java:33,48)|
|8|`/api/v1/workflow/participant/**`|**WorkflowParticipantController — 7** (:63)|
|9|`^/api/v1/storage/share-links/{uuid}$`|**FileStorageController.downloadShareLink — 1** (:187)|
|10|`^/share/{uuid}$`, ^/invite/{uuid}$|ReactRoutingController SPA shells|
|11|`/v1/api-docs`, static dirs, `.js/.css/.wasm/.html`|ReactRoutingController|
|12|`/mcp` (when `mcp.enabled=true`)|McpServerController — own chain, fail-closed JWT|

**Count: 323 mapping annotations in-tree; ~20 reachable with no credential, 0 of them on /api/v1 tools.**

Plus: **when `SECURITY_ENABLELOGIN=false`, `UserAuthenticationFilter:82-86` returns before any
check and `SecurityConfiguration:497-499` does `anyRequest().permitAll()` — all 323 routes become
unauthenticated. This is the shipped default in every compose file**
(docker/compose/docker-compose.yml:21, fat.yml:25, ultra-lite.yml:24, embedded/compose/*:21-27).

**5 most execution-capable unauthenticated handlers — none reaches exec:**
1. WebhookReceiverController.receive — file write, but HMAC verified at :70 *before* spool; WebhookSpool:42-50 re-checks `target.startsWith(dir)`.
2. WorkflowParticipantController.submitSignature :139 — .p12/.jks/.pem upload into a keystore loader; needs a valid participant token.
3. WorkflowParticipantController.validateCertificate :270 — DTO validation decodes the image and caps it at 4096px/side (WetSignatureMetadata:112-120).
4. MobileScannerController.upload → MobileScannerService:116-122 — sanitize `[^a-zA-Z0-9._-]`→`_` + `startsWith(sessionDir)`.
5. FileStorageController.downloadShareLink :187 — token-scoped read, gate at canAccessShareLink.

## 2. Pattern hits

| P | site | verdict |
|---|---|---|
|1 tautological guard|none|—|
|2 missing sibling|argv built 3 ways for gs (GeneralUtils:1210, RepairController:80, CompressController:1210), qpdf (RepairController:100, CompressController:1283), tesseract (OCRController:437); all pass temp paths as discrete elements; **no copy missing a guard**|no gap|
|2 (other)|`FILENAME_SANITIZE_PATTERN` vs `SESSION_ID_VALIDATION_PATTERN` (MobileScannerService:28-29) — sanitizer allows `.`, validator does not|inert (both under `startsWith` re-check)|
|3 identity not capability|UserAuthenticationFilter trusts `X-API-KEY`(:106) then `isPublicAuthEndpoint` on a **decoded** URI (:141); STRICT_PATH_CHARS blocks dot-segments reach|unexploitable as read|
|4 guard in dead branch|**65`Filenames.toSimpleFileName` call sites**; the ~10 that skip it (CompressController:1098, RepairController:143, CropController:232/295, ExtractImageScans:89) feed only *response* filenames — argv slots are server temp paths, not filenames|no hit|
|5 concatenation|7 `"-sOutputFile=" + <our temp path>`, `"--jpeg-quality="+int`, `"--angle_threshold"+String.valueOf(float)`; **zero `"--opt=" + requestField`**|inert|

Shell-string exec exists only at SPDFApplication.java:156-160 (xdg-open at startup).

## 3. Best candidate — the argv hypothesis is measured-FALSE

**Candidate:** `/api/v1/misc/ocr-pdf` → OCRController:275-278 `["--language", String.join("+", selectedLanguages)]`.

**Refutation condition (state before measuring):** *the hypothesis dies if either (a) no request-derived
value occupies an argv element that a GNU tool would parse as an option, or (b) the only such value
cannot produce a second effect (command execution or file write).*

*(a) measured-true:* `selectedLanguages` is an unvalidated `List<String>` from the multipart form, so
`--jobs` becomes argv[i]. *(b) measured-true:* it dies — no shell, so no injection; and acrmypdf/ocrmypdf
ship as Python console scripts, so getopt's `--`-stripping and GNU option-letter exec
(`--output=x`) do not reach an exec.

**What would settle it** (unmeasured, gated on the lab having no docker):
`docker run --rm stirlingtools/stirling-pdf` + `POST /api/v1/misc/ocr-pdf` with
`languages[]=--jobs` `languages[]=--output=/tmp/pwn`, then `ls /tmp/pwn` — **measured-false
this session for the code path; runtime binary behaviour unmeasured.**