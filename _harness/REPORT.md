# REPORT — foreign-origin authManager / server-registration, measured

**Refutation condition (written before measuring):** if the foreign page's authManager calls do not reach the main process, the preload does not carry them across origins and this lead is dead.

Harness: `~/kchartest/{preload_auth.js,main_auth.js}` (preload mirrors `externalAPI.ts:165-181` verbatim, incl. `logout`; stub `ipcMain.handle` for `server-added`/`server-deleted`). Electron 33.4.11, xvfb, loopback only: 4301 = origin holding the preload, 4302 = second foreign origin.

## 1. What I measured (file:line)

- kChat source @ 316b816: `src/main/preload/externalAPI.ts:165-181` exposes `tokenRequest/refreshToken/resetToken/addTeam/deleteTeam/logout`; `addTeam`→`server-added` (`:169`), `deleteTeam`→`server-deleted` (`:170`), `logout`→`reset-auth`+`update-teams`+`reload-current-view` (`:171-180`). Channels at `src/common/communication.ts:141-146`.
- **Zero** registrations of `server-added`/`server-deleted` anywhere in `src/` (grep for `ipcMain.handle/handleOnce(SERVER_ADDED|'server-added')` → exit 1). kChat-parity run reproduces this: main prints `No handler registered for 'server-added'`.
- Run A (stub handler, `auth.log`): after a cross-origin nav 4301→4302, the foreign page held `authManager` with all 6 keys (control window same origin, no preload: `undefined`), and main received `server-added` with **exact attacker args** `{"url":"http://127.0.0.1:9999","name":"evil","order":7,"tabs":[...]}`, `senderFrame.origin=http://127.0.0.1:4302`; `server-deleted` (no args); `reset-token`; `reset-auth`; `update-teams` `[{"name":".","url":"https://kchat.infomaniak.com",...}]`; `reload-current-view`. Page-visible results: `{"ok":true}`, `{"ok":true}`, `true`, `"resolved"`.
- Run B (kChat parity, no stub, `auth_parity.log`): `server-added`/`server-deleted` **still left the renderer** and hit main's dispatcher → rejected as "No handler registered"; `reset-token`, `reset-auth`, `update-teams`, `reload-current-view` were received normally.
- Run C (`msg.log`): the **legacy postMessage bridge** `externalAPI.ts:251-334` is live from the foreign origin. Its guard is `if (origin !== window.location.origin) return` — inside a foreign page that origin *is* the foreign origin, so it always passes. Measured: foreign page postMessage → main received `update-teams [{"name":"EVIL","url":"http://127.0.0.1:9999/","teamInfo":{...}}]` from `origin=http://127.0.0.1:4312`, plus `update-teams` reset payload. Downstream (`main/app/initialize.ts:339-368` → `initReceivedServer` → `common/servers/serverManager.ts:224-249` `addServer` with that URL, and `removeServer` for absent ones) is source-traced, not executed.

## 2. Claims

| claim | true/false/unmeasured | evidence |
|---|---|---|
| foreign-origin page holds `authManager` (all 6 keys) | measured-true | Run A/B: keys `tokenRequest,refreshToken,resetToken,addTeam,deleteTeam,logout`; preload-less control `undefined` |
| `addTeam({url:...})` from foreign page reaches main with attacker args | measured-true | Run A `RECV server-added ARG={"url":"http://127.0.0.1:9999",...}`, origin 4302 |
| `deleteTeam()` reaches main | measured-true | Run A `RECV server-deleted (no args)` |
| kChat actually has a `server-added` handler registering a server | **measured-false** | grep exit 1; Run B "No handler registered for 'server-added'" |
| `currentServer.url` becomes attacker-chosen via `addTeam` | measured-false (refuted) | same as above; invoke rejects |
| `resetToken`/`logout` reach main from foreign page | measured-true | Run A/B: `reset-token`, `reset-auth`, `update-teams`, `reload-current-view` all received |
| postMessage bridge `update-teams` accepted cross-origin with arbitrary server URL | measured-true (IPC arrival), downstream unmeasured | Run C `RECV update-teams ARG=[{"name":"EVIL","url":"http://127.0.0.1:9999/"...}]` |
| that URL reaches `ServerManager.addServer`/`currentServer.url` → kmeet `nodeIntegration` window | unmeasured | `initialize.ts:339-368`, `serverManager.ts:224-249`, `kmeetCallWindow.ts:191-196,213` source only |
| kmeet window loads `${currentServer.url}static/kmeet.js` with nodeIntegration | unmeasured (source) | `kmeetCallWindow.ts:191,192,196,213` |

## 3. Verdict

The `addTeam`/`deleteTeam` lead is dead — the preload does carry both calls across origins, but kChat registers no handler for `server-added`/`server-deleted`, so nothing registers a server and `currentServer.url` cannot be moved that way; the surviving live channel is the unanchored `origin !== window.location.origin` guard on the legacy `update-teams` postMessage bridge (`externalAPI.ts:251,317`), which did deliver an attacker-chosen server URL to `ipcMain` and is the path worth chasing next.
