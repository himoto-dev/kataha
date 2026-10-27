# MEASURED: externalAPI surface from a foreign origin

**Refutation condition (written before measuring):** if only token methods are reachable, or desktopAPI/callManager are absent on the foreign page, this lead is dead. **Measured: refuted** — all three objects and all 51 methods are present and callable.

## 1. What was measured

Harness ~/kchartest/surf (loopback 4311 server / 4312 foreign), widget URL answering 302 to the foreign origin, preload copied 1:1 from `src/main/preload/externalAPI.ts` (desktopAPI 94-162, authManager 165-181, callManager 185-190, legacy postMessage bridge 251-379). Main-process handlers replicated the real guard logic with inert effects: getDesktopSources `callsWidgetWindow.ts:410-422`, forwardToMainApp `:553-562`, shareScreen `:389-398`, link click `:572-594`, notification `notifications/index.ts:68-72`, history push `viewManager.ts:646-660`. Two windows measured separately: the server-view window (registered view, foreign origin) and the widget window (302 redirect, foreign origin). Result files: `_sub_result_guard.json`, `result_leak.json`.

## 2. Table

| method | reachable from foreign origin | what the main handler would do |
|---|---|---|
| tokenRequest / refreshToken | **true** (both windows) | `viewManager.ts:298-301`, `:112-115` — return token / refresh (recorded finding, re-confirmed) |
| resetToken, legacy `TOKEN_REFRESHED` | **true** | `tokenManager.ts:106-124` → `save()` → **fs.writeFileSync** to fixed token-store path — filesystem write, content attacker-supplied, path not |
| logout / RESET_AUTH | true | `viewManager.ts:303-310` revoke + clearCache + clearStorageData |
| **getDesktopSources(opts)** (arg: SourcesOptions) | **true in server-view window**; blocked in widget (`:415`) | `callsWidgetWindow.ts:410-470` → PermissionsManager (`permissionsManager.ts:162+`) → **desktopCapturer.getSources → screen/window thumbnails returned to caller** |
| shareScreen | false | `:392` sender != mainView → blocked |
| openLinkFromCalls(url) | true in widget (`:575` passes); blocked in server view | `:583-593` parseURL → handleDeepLink; only navigates if URL matches a **configured** server (`viewManager.ts:356-359` ignores others) |
| sendBrowserHistoryPush(path) | true in server view; blocked in widget | `viewManager.ts:646-660` navigate current view to serverOrigin+path |
| sendNotification(...,url,...) | true in server view; blocked in widget | `notifications/index.ts:54-73` native notification w/ attacker title/body/url |
| **openKmeetCallWindow(callInfo)** (arg incl. url) | **true from both windows, no sender guard** | `initialize.ts:326` → `intercom.ts:152` → `kmeetCallWindow.ts:179-203`: **BrowserWindow with nodeIntegration:true, contextIsolation:false, webSecurity:false** |
| openCallDialing(callInfo) | true (both) | `callDialingWindow.ts:30,74-76` new BrowserWindow, local page |
| addTeam / deleteTeam | present, **call rejects** | no ipcMain registration exists for SERVER_ADDED/SERVER_DELETED anywhere in src/main |
| remaining 40 methods | true (present, callable, killed only by per-view guards above) | acks / listeners |
| shell.exec / arbitrary-path write / download trigger | **false** — no exposed method reaches shell, downloadURL, or a caller-supplied fs path | measured by enumerating the 51 handlers |

**ipcRenderer leak probe:** `unregister` and `callManager.on*` return sanitized objects — `invoke/send/on` all `undefined`; raw-channel invoke unavailable. No allowlist bypass. Horizontal escalation beyond the 51 names: **measured-false**.

## 3. Verdict

Not just token disclosure: the foreign page reaches **screen-capture source enumeration with thumbnails** (getDesktopSources, server-view window) and a **nodeIntegration:true / contextIsolation:false / webSecurity:false window** (openKmeetCallWindow, ungated from both windows) — two capabilities materially above the recorded ceiling — while no exposed method gives a shell call, a caller-chosen write path, or a download.