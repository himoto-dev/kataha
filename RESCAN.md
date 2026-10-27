# RESCAN — the five patterns, as mechanical detection procedures

*Every pattern here was derived from a finding that was **measured**, not guessed. Each one carries the
instance that produced it, the mechanical detection, and what a hit looks like versus what a false positive
looks like. **A hit is not a finding; a hit is a place to measure.***

---

## Pattern 1 — the tautological guard

**Source instance.** `kChat externalAPI.ts:253`: `if (origin !== window.location.origin) return;` — inside a
foreign page both sides are the foreign origin, so the guard passes everything the page posts to itself.
Measured against a guard-deleted build: identical for own-origin messages, different for cross-frame ones.

**Detection.** Find every comparison where both operands derive from the same runtime source:
```text
TS/JS   grep -rn 'origin !==\|origin ===\|!== window\.\|=== window\.' src
        grep -rn 'senderFrame\|event\.sender\.getURL\|getURL()' src   # then check what it is compared to
C++     grep -rn 'compare(\|== .*->url()\|isSame' src | grep -i 'origin\|host\|url'
Rust    grep -rn 'origin ==\|== origin\|assert_eq!(.*url' src
```
**Hit:** a comparison whose right side is a property of the *same object* the left side came from.
**False positive:** a guard comparing against a **config-derived** value (a configured server URL, an allowlist).
**The question to answer:** *what is the right-hand side derived from, and can the attacker influence it?*

---

## Pattern 2 — the missing sibling

**Source instance.** `callsWidgetWindow.ts:323` gives `will-redirect` an unconditional `preventDefault()` on
`this.popOut`; `this.win`, twenty lines up, has none. Second instance: `isCallsWidget` guards four widget
channels and not the fifth (`GET_DESKTOP_SOURCES`).

**Detection.** For each guard *kind*, enumerate every site that should carry it and find the gap:
```text
TS      grep -rn 'will-redirect' src        # then: which windows have it, which do not
        grep -rn 'will-navigate' src        # same
        grep -rn 'ipcMain\.handle' src     # then: which handlers check the sender, which do not
C++     grep -rn 'setBypassCheck\|canRun\|checkPermission' src | sort | uniq -c
Rust    grep -rn 'fn can_run\|fn validate\|fn check_' src
```
**Hit:** a structure repeated N times where the guard appears N-1 times.
**False positive:** the unguarded copy loads only local content, or the guarded one is guarded for a reason that
does not apply. **State which, per site.**

---

## Pattern 3 — identity instead of capability

**Source instance.** `callsWidgetWindow.ts:415`: `event.sender.id !== this.mainView.webContentsId` — checks
**which view** is asking, then trusts a URL taken from the view's *configuration* rather than the requesting
**document**. A foreign page inside that view passes.

**Detection.** Find every handler that resolves a sender to an object and then reads a URL/host/path from that
object instead of from the sender frame:
```text
TS      grep -rn 'getViewByWebContentsId\|sender\.id' src
        # for each: does the body use event.senderFrame.url / getURL(), or a stored config URL?
C++     grep -rn 'senderId\|peerId\|peer.*url' src
```
**Hit:** the check names the container; the trust decision uses something the container *has*, not what the
requester *is*.
**False positive:** the container holds exactly one document and cannot navigate (a local-HTML window).

---

## Pattern 4 — the guard in a dead branch

**Source instance.** `isValidURL` exists at `url.ts:25` and the server-construction path calls only `parseURL`.
Second instance, measured: `will-navigate` **does not fire at all** for a programmatic `loadURL`, so the app's
only origin control is absent from every `loadURL` path.

**Detection.** For every validator, find its call sites; for every sink, find which validators run before it:
```text
TS      grep -rn 'export const isValid\|function isValid' src   # then grep each name for call sites
        grep -rn 'loadURL\|loadFile\|load(' src          # then: which of these validate the URL?
C++     grep -rn 'isValid\|validate\|check.*Url' src | grep -v test
Rust    grep -rn 'fn is_valid\|fn validate' src
```
**Hit:** a validator with zero call sites on the path that needs it, or a sink reached without any of them.
**False positive:** the value is not attacker-influenced at that point. **Trace the value, not the function.**

---

## Pattern 5 — concatenation instead of URL construction

**Source instance.** `viewManager.ts:657`: `serverUrl + path`. Measured with the real `url.ts`: the path
`@evil.example/` yields a URL whose host is `evil.example`, and Electron 33.4.11 loads it and runs the preload
on the new origin. **No sink at HEAD, so a note rather than a finding — but the pattern is one refactor from a
bug.**

**Detection.** Find string arithmetic that produces a URL:
```text
TS      grep -rn '\${.*url.*}\${\|url + \|+ "/" + \|origin}' src
C++     grep -rn '\+ "/"' src | grep -i 'url\|path'; grep -rn 'QStringLiteral("/")' src
Rust    grep -rn 'format!("{}/{}' src
```
**Hit:** a URL built by `+` or `format!` where one operand is attacker-influenced.
**False positive:** the attacker-influenced part is a **path** that always begins with `/` (which cannot move
the authority), or the result is used only as a map key.

---

## Why these five and not 'look for bugs'

**Every one of them was a finding that survived the admission gate.** None was invented from a checklist.
**The 18 hardening notes are what these patterns produced when the answer was 'the control is there' — they are
the negative training set, and they are as useful as the hits:** they tell you which grep results are noise.

## Per-target plan

| target | patterns to try first | why |
|---|---|---|
| kChat (TS, 30,259) | 2 and 4 | already yielded findings; the codebase repeats its structures, so sibling gaps are findable |
| kDrive (C++, 137,828) | 1, 3, 4 | a sync engine compares paths and hosts constantly; `libsyncengine` is where the comparators live |
| lightway (Rust, 39,391) | 1 and 4 | small core, explicit validators, and a `try_from_wire` parsing surface |
| stocked programmes | 5 | web assets: URL building in front-end code |

**Order: kChat first (highest hit rate so far), then kDrive's comparators, then lightway.** A pattern that
produces nothing on its best target stops being tried on the others, and that stop is recorded.
