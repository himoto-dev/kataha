# MEASURED: externalAPI surface on a foreign-origin page

**Refutation condition (written first):** if only the token methods are reachable, or desktopAPI/callManager are absent on the foreign page, this lead is dead. **Result: refuted** — all three objects and all 51 methods are present and callable.

## 1. What was measured

Harness `~/kchartest/surf` (loopback 4311 = server origin, 4312 = foreign origin). Widget URL answers 302 → foreign origin (popOut-parity window, no `will-redirect` guard, `callsWidgetWindow.ts:175,236-242`). Preload copied 1:1 from `src/main/preload/externalAPI.ts` (desktopAPI 94-162, authManager 165-181, callManager 185-190, legacy postMessage bridge 251-379). Main handlers replicated real guard logic with inert effects: `callsWidgetWindow.ts:389-398, 410-422, 553-562, 572-594`; `viewManager.ts:646-660, 723-742`; `notifications/index.ts:54-73`; `intercom.ts:152`. Two windows measured separately: the **server view** window (a registered view, foreign origin) and the **calls widget** window (302 → foreign origin). Artifacts: `_sub_result_guard.json`, `result_leak.json`, `surf/run3.log`.

## 2. Table

| method | foreign origin reachable | what the main handler would do |
|---|---|---|
| tokenRequest / refreshToken | **true** (both windows) | `viewManager.ts:298-301` / `:112-115` — return / rotate token (recorded finding, re-confirmed) |
| resetToken + legacy `TOKEN_REFRESHED` | **true** (both) | `tokenManager.ts:106-124` → `save()` → **fs.writeFileSync** to a fixed token-store path, attacker-supplied content |
| logout (`RESET_AUTH`) | true (both) | `viewManager.ts:303-310` revoke + clearCache + clearStorageData |
| **getDesktopSources(opts)** — **takes an argument** | **true in the server-view window**; blocked in widget (`:415`) | `callsWidgetWindow.ts:410-470` → PermissionsManager → **desktopCapturer.getSources(opts) → screen/window thumbnails returned to caller** |
| shareScreen(sourceID,withAudio) | false (widget) | `:392` sender ≠ mainView → blocked |
| openLinkFromCalls(url) — **takes a URL** | true in widget (`:575` passes); false in server view | `:583-593` parseURL → handleDeepLink; navigates only if the URL matches a **configured** server (`viewManager.ts:356-359` drops others) |
| sendBrowserHistoryPush(path) — **takes a path** | true in server view; false in widget | `viewManager.ts:646-660` navigates the current view to serverOrigin+path |
| sendNotification(...,url,...) | true in server view; false in widget | `notifications/index.ts:54-73` native notification with attacker title/body/url |
| **openKmeetCallWindow(callInfo)** — **takes an object with url** | **true from both windows; no sender check at all** | `initialize.ts:326` → `intercom.ts:152` → `kmeetCallWindow.ts:179-203`: creates a BrowserWindow with **nodeIntegration:true, contextIsolation:false, webSecurity:false**, loading local `kchat-desktop://renderer/call.html` |
| openCallDialing(callInfo) | true (both) | `callDialingWindow.ts:30,74-76` new BrowserWindow, local page |
| addTeam / deleteTeam | present, **call rejects** | no `ipcMain` registration for SERVER_ADDED / SERVER_DELETED exists anywhere in `src/main` |
| other 40 methods | true (present, callable; only per-view guards above) | acks / listener registration |
| shell call, caller-chosen write path, download trigger | **false** | enumerated all 51 exposed names; none reaches `shell`, `downloadURL`, or an fs path from the caller |

**ipcRenderer leak probe:** `unregister` and `callManager.on*` return sanitized objects — `invoke`/`send`/`on` are all `undefined`; raw-channel invoke never became available. Allowlist bypass: **false**.

## 3. Verdict

Beyond token disclosure the foreign page reaches **screen-source enumeration with thumbnails** (getDesktopSources) and an **ungated call to spawn a nodeIntegration:true / webSecurity:false window** (openKmeetCallWindow), while no exposed method yields a shell call, a caller-controlled write path, or a download.

**Unmeasured:** whether the PermissionsManager prompt for `screenShare` auto-grants for a foreign-origin view (headless xvfb, no dialog observed), and whether `callInfo` fields reach the privileged window's `call.js` in a way that yields code execution.