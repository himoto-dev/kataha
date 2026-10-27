REPORT — filebrowser (Go), HEAD = v2.63.23 / commit 833d908, cloned + built + run on lab (127.0.0.1 only, no third-party traffic).

1) UNAUTHENTICATED SURFACE (router http/http.go)
Auth middleware = withUser/withAdmin (http/auth.go:116,146), applied per-route via the "monkey" closure. Routes WITHOUT it — 7 registrations:
  L45 GET /health
  L46 /static (PathPrefix -> static handler)
  L47 NotFoundHandler = SPA index (this is what serves "/")
  L52 /api/login          (unwrapped: calls auther.Auth)
  L53 /api/signup         (unwrapped, gated only by settings.Signup)
  L93 /api/public/dl/     (withHashFile: share-hash gate, not a session)
  L94 /api/public/share/  (withHashFile)
All other 25 registrations sit behind withUser/withAdmin. Measured on the built binary: /health 200; /api/signup 405 with signup off, 200 with --signup; /api/public/* 404 on unknown hash; everything else 401.

5 most execution-capable (ranked):
 1 /api/signup — http/auth.go:184. Reaches user store write + CreateUserHome (settings/dir.go:56 -> MakeUserDir path.Join + MkdirAll). Highest-value: it mints a live credential from nothing.
 2 /api/public/dl/ — http/public.go:131 -> rawDirHandler (http/raw.go:171) -> archives.Zip/Tar streaming (archive construction, per-entry name building) and rawFileHandler ServeContent.
 3 / "index" — http/static.go:107 -> handleWithStaticData (24): html/template with custom delims "[{["/"}]}" Execute over embedded index.html; data is settings-derived, not request-derived.
 4 /static — http/static.go:117: filepath.Join(Branding.Files, r.URL.Path) into http.ServeFile (132/141) and assetsFs.Open(r.URL.Path+".gz") (151).
 5 /api/public/share/ — http/public.go:119, JSON listing of the shared subtree.

2) PATTERN TABLE (unauth handlers only)
P1 tautological guard — none. withHashFile's ConstantTimeCompare(token, link.Token) compares attacker input to a server-stored secret: not same-source. measured-false.
P2 missing sibling — public.go:113-115 canonicalizes by hand *because* public routes skip withUser (the code comment says so); preview.go:51-53 reads mux.Vars instead of r.URL.Path and documents the same gap. static.go:132 joins r.URL.Path with no slashClean, unlike every withUser handler. measured: router-level cleaning makes the divergence inert (see P5).
P3 identity not capability — withHashFile:17 resolves the share hash, loads the *owner* user, and grants that user's Perm/Commands. It answers "which link" not "what may this requester do". measured-true, and confined: ScopedFs rebase + checkerPrefix keep the visitor inside the shared subtree (traversal probes 301/404).
P4 guard in dead branch — auth.go:213-219 (Perm.Execute=false, Commands=[]) exists only since commit b6a4fb1f (2026-03-28, first tag v2.62.2). Before it, signup users inherited Defaults, where Perm.Execute defaults **true** (measured in db). Escalation still needs admin-granted commands (commands.go:64 checks EnableExec+Perm.Execute, then slices.Contains(Commands)), and Commands defaults empty — measured-false for direct exec.
P5 concatenation — static.go:132/151, public.go:115. measured-false: gorilla/mux ServeHTTP cleanPath redirects any ".." before the handler (301 to the cleaned path), so the join never receives a traversal segment.

3) BEST CANDIDATE + REFUTATION
/appi/signup (auth.go:184) with the default settings scope. Measured-true on v2.63.23: POST /api/signup -> login token; that token then read /api/raw/secret.txt 200 "TOPSECRET", /api/raw/shared/a.txt 200 (another user's share root), and listed "/" — log line "new user: eve9, home dir: [/]". The new user's Fs is the whole served root, not a private home: Defaults.Apply copies Defaults.Scope ("." -> "/") and CreateUserDir defaults false. Writes were refused (404, Perm.Create on scope root blocked), exec unreachable (Commands empty).
Refutation condition: if defaults.scope is anything other than the server root, or createUserDir is true (per-user /users/<name> home), the same signup user's Fs is a ScopedFs confined to its own directory and /api/raw of a peer path returns 403/404. One measurement settles it: signup, then GET /api/raw/<any-peer-file> and compare 200 vs 403 — I measured 200 on default config.
Honest boundary: this is unauthenticated *read of the whole served tree*, not RCE. It becomes key-exposure->admin-JWT forgery only where the settings DB sits inside the served root (operator-dependent; in my lab I had to copy db.db in to demonstrate forging /api/users 200 — stated as measured-true for that placement only). No unauthenticated exec, archive-extraction, template-injection or deserialisation sink was found reachable in HEAD. Counts: 7 unauth registrations, 0 P1, 2 P2, 1 P3, 1 version-window P4, 0 exploitable P5.
