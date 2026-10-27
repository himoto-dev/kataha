# MEASURE — kChat call-window Node sink (kmeet.js)

**Refutation condition (written first):** if the script does not load, or loads without `require`, the Node-sink link is dead and finding 4 downgrades to server-list integrity only. → **Not triggered.**

## 1. What I measured

Harness: `~/kchartest/sink/` on lab 192.168.182.151 (Electron v33.4.11, `xvfb-run -a ./node_modules/.bin/electron sink/main.js --disable-gpu`).
- `main.js` — BrowserWindow with exactly `nodeIntegration:true, contextIsolation:false, webSecurity:false, sandbox:false` (mirror of `kmeetCallWindow.ts:186-197`), a `kchat-desktop` scheme registered privileged/standard/secure with a protocol handler that honours the `/renderer/...` path (`initialize.ts:288-294`), `loadURL('kchat-desktop://renderer/index.html')`, and on `dom-ready` `webContents.send('load-server-url', 'http://127.0.0.1:4399/static/kmeet.js')` (`kmeetCallWindow.ts:211-214`).
- `index.html` — real `src/renderer/calls/call.html` structure (`<div id="app"/>` plus the **verbatim CSP meta** from `call.html:5`) with the `loadFile()`/`onLoadServerUrl` block copied from `call.ts:5-25`.
- `preload.js` — only the channel from `preload/call.ts:140` (`onLoadServerUrl` → `ipcRenderer.on('load-server-url')`).
- Loopback HTTP server 127.0.0.1:4399 serving `/static/kmeet.js` = `try{require('fs').writeFileSync('/tmp/KMEET-SINK-PROOF','ran');document.title='NODE-RAN'}catch(e){document.title='NO-NODE'}`.

**4 runs, 4 distinguishable outcomes:**

| run | env | log |
|---|---|---|
| A sink (repeat x2) | NIT=1, ctxIso=0, webSec=0 | `renderer-console: src http://127.0.0.1:4399/static/kmeet.js` → `http GET /static/kmeet.js` → `SCRIPT-LOADED` → `RESULT {"title":"NODE-RAN","proofExists":true,"proofBody":"ran","meta":"variant=sink type=function","probe":"{req:\"function\",proc:\"object\",title:\"NODE-RAN\",scripts:[...]}"}` |
| B negative (same prefs, **no message**) | `KC_SKIP_SEND=1` | `dom-ready -> SKIP send` → `title:\"\", scripts:[]`, PROOF absent (so A is caused by the message, not by anything else) |
| C control-1 | NIT=0, **ctxIso=0**, webSec=0 | script loads (`SCRIPT-LOADED`) but `title:"NO-NODE"`, `req:"undefined"`, PROOF absent |
| D control-2 (requested control) | NIT=0, ctxIso=1 | script loads, `title:"NO-NODE"`, `req:"undefined"`, PROOF absent |

`cat /tmp/KMEET-SINK-PROOF` → `ran` (A only).

## 2. Claim table

| claim | status | evidence |
|---|---|---|
| A server-derived URL reaches the renderer as `load-server-url` and is appended as `<script src>` | measured-true | run A log: `src http://.../kmeet.js` → `SCRIPT-LOADED`; source `call.ts:23-25`, `kmeetCallWindow.ts:213` |
| The remote script actually executes in that window | measured-true | run A: HTTP GET hit the loopback server and the script's side effects ran (`document.title` changed, file written) |
| `require` (full Node) is available to that script | measured-true | `typeof require === "function"` in the page probe; `/tmp/KMEET-SINK-PROOF` = `ran`; `process` object present |
| The real call.html CSP blocks it | measured-false | real CSP (`call.html:5`) sets only img/style/media-src, no script-src/default-src; script loaded and ran with it in place |
| Node access depends on the kChat webPreferences (not the harness) | measured-true | C (only NIT flipped, ctxIso kept false) → `NO-NODE`; D → `NO-NODE`. Same URL, same protocol, only the three prefs differ |
| Dead-link refutation condition | measured-false | neither branch of the refutation occurred |

## 3. Verdict

**The Node-sink link is live:** kChat's call window (nodeIntegration:true, contextIsolation:false, webSecurity:false) executes a script fetched from the server-derived `currentServer.url + 'static/kmeet.js'` with full `require`/`process` in the page — flipping only `nodeIntegration:false` removes it — so finding 4 stays a server-to-RCE chain and must **not** be downgraded to server-list integrity.
