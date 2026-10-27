# MEASURED: legacy postMessage bridge (kChat 316b816) in Electron harness ~/kchartest

Refutation condition (written before measuring): if the guard compared `event.origin` against a
trusted/configured origin (the kChat server) rather than the page's own origin, the lead is dead.

## 1. What was measured

Preload build: `~/kchartest/preload_src.ts` = externalAPI.ts:9-69 (import list) + `IKOrigin` (ikConfig.ts:8)
+ **externalAPI.ts:249-379 byte-for-byte** (md5 `4875c4bbfae646c088e3e5d166bfd10e`, identical to
`sed -n '249,379p'`) + :382 + :463-486. Bundled with esbuild, guard visible at `preload_bridge.js:32`.
Control build `preload_noguard.js` = same file with :253-255 deleted.

Guard (externalAPI.ts:253-255):
```ts
if (origin !== window.location.origin) {
    return;
}
```
It compares the MessageEvent `origin` against **the page's own `window.location.origin`**. It never reads
server config; `IKOrigin` appears only inside the `reset-teams` payload (:311).

Harness: main_bridge.js (BrowserWindow, contextIsolation:true, nodeIntegration:false, preload_bridge.js),
three 127.0.0.1 servers: 4311 trusted, 4312 foreign, 4313 cross-origin iframe host.

## 2. Table

| claim | measured | evidence |
|---|---|---|
| Guard is `if (origin !== window.location.origin) return` | true | externalAPI.ts:253; preload_bridge.js:32 |
| Guard compares against the page's own origin, not the configured server | true | :253 only; IKOrigin used at :311 for reset-teams only |
| Own-origin message from a foreign page passes | true | P2: IPC `update-teams` marker `P2-foreign`, senderFrameUrl http://127.0.0.1:4312/foreign, isMainFrame=true, senderId=1 |
| Identical to no-guard build for own-origin | true | result_bridge_verbatim vs _noguard: P1/P2 rows identical |
| Guard stops a cross-origin iframe posting to the parent (control) | true | P3/P4/P6: preload listener saw `origin=http://127.0.0.1:4313` / `"null"`, `srcIsThisWindow=false`; **zero** IPC. Same cases in noguard build *do* deliver |
| Bridge reaches a filesystem primitive | true | `token-refreshed` → real `TokenManager.handleStoreToken` (tokenManager.ts:106-114, save :117-119 `fs.writeFileSync`) created `/tmp/kchat-*/tokens.json` = `{"token":"PROBE-P2-trusted-own-origin"}` from the foreign page |
| Bridge reaches a shell primitive | false | no `shell`/`openExternal` in :251-379; `calls-link-click` → viewManager deep link, gated by `isCallsWidget` (callsWidgetWindow.ts:575) — measured false for a plain page |
| Bridge can navigate a window off-origin | unmeasured | `browser-history-push` delivered (:283-286); verbatim URL build (viewManager.ts:653-657) yields origin `http://evil.example` for path `@evil.example/`, but :646-680 only loads closed-view/server URLs and sends a renderer message — no cross-origin load proven |

## 3. Message types the bridge can post (externalAPI.ts:256-378)

`webapp-ready`/`get-app-version` (GET_APP_INFO/THEME, reply only) · `dispatch-notification` (NOTIFY_MENTION
invoke) · `browser-history-push` (BROWSER_HISTORY_PUSH send) · `history-button` ·
`calls-link-click` · `call-dialing` → CALL_RINGING → callDialingWindow.create (new BrowserWindow,
detached JSON `info-received`) · `token-refreshed` → **fs write** · `call-focus` · `reset-teams` ·
`update-teams` → updateTeamsHandler (:339) · `user-locale` · `switch-server` · `teams-order-preference` ·
`preferred-theme` · `calls-widget-share-screen` · `calls-join-call` (invoke, gated by
`getViewByWebContentsId` :495 — **unmeasured**: harness has no ViewManager registry) · `calls-joined-call` ·
`calls-join-request` · `calls-widget-resize` · `calls-error` · `theme-changed`.

## 4. Verdict

The guard is real but tautological — it authenticates a frame to itself, so it blocks cross-frame
senders yet passes every message a page posts to its own window, which is exactly the path that reached
ipcMain, a filesystem write, and the team/server configuration handler.