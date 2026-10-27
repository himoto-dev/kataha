## REPORT — alist `GET /sd/:share_id/*path?type=thumb` (unauthenticated)

Build: alist `92e7453` (2026-10-21, remote alistgo/alist), go1.25.3, built `/tmp/al2/alist`, served 127.0.0.1:5244. Shares created through admin API: `aCXJmSj8` (/lab dir), `NWslA8SZ` (/lab/clip.mp4), `vmqX0kcZ` (/lab/broken.mp4) — all `"has_password":false,"expires_at":null`.

### 1. Raw exchanges (no Authorization header, no sign, no cookie)

- **(a) valid media** `/sd/aCXJmSj8/clip.mp4?type=thumb` → `HTTP/1.1 200 OK / Content-Type: image/png / Content-Length: 6920`, real PNG, no JSON.
- **(b) non-media** `/sd/aCXJmSj8/note.txt?type=thumb` → 200, body 150 B:
  `{"code":500,"message":"failed link: failed get link: ffmpeg-go failed to resize image /tmp/al2/files/note.txt to buffer: exit status 183","data":null}` — path only, **no stderr**.
- **(c) nonexistent** `/sd/aCXJmSj8/nope.mp4?type=thumb` → `{"code":404,"message":"object not found","data":null}` (53 B).
- **(d)** traversal `..%2F..%2Fetc%2Fpasswd` → `{"code":404,"message":"failed get parent list: failed get dir: object not found"}`; query-ish `broken.mp4%3Ftype%3Dthumb` → `object not found`; protocol-ish `concat:clip.mp4` (exists, garbage) → same leak as (e).
- **(e) THE LEAK** `/sd/vmqX0kcZ?type=thumb` and `/sd/aCXJmSj8/broken.mp4?type=thumb` (59-byte text file with .mp4 extension) → `HTTP/1.1 200 OK`, body **2219 B**:

```json
{"code":500,"message":"failed link: failed get link: [ffprobe version 6.1.1-3ubuntu5 Copyright (c) 2007-2023 the FFmpeg developers\n  built with gcc 13 (Ubuntu 13.2.0-23ubuntu3)\n  configuration: --prefix=/usr --extra-version=3ubuntu5 --toolchain=hardened --libdir=/usr/lib/x86_64-linux-gnu --incdir=/usr/include/x86_64-linux-gnu ... [66 --enable- / 4 --disable- flags]\n  libavutil 58.29.100 / 58.29.100 ... libpostproc 57.3.100 / 57.3.100\n[mov,mp4,m4a,3gp,3g2,mj2 @ 0x5e46f8e7b680] Format mov,mp4,... detected only with low score of 1, misdetection possible!\n[mov,... @ 0x5e46f8e7b680] moov atom not found\n/tmp/al2/files/broken.mp4: Invalid data found when processing input\n] exit status 1","data":null}
```

Same leak via `/sp/vmqX0kcZ?type=thumb`. Field containing stderr: **`message`** (2168 B), banner portion 1890 B.

### 2. Claims

| claim | state | evidence |
|---|---|---|
| share creatable with no password / no expiry | measured-true | `"has_password":false,"expires_at":null` |
| real share_id required | measured-true | `/sd/doesnotexist?type=thumb` → `{"code":404,"message":"record not found"}` |
| unauth request leaks stderr | measured-true | 2168-B `message`, 2219-B body |
| ~2,220 bytes | measured-true | body 2219 B; message 2168 B |
| ffmpeg version disclosed | measured-true | `ffprobe version 6.1.1-3ubuntu5` |
| build flags disclosed | measured-true | 66 `--enable-`, 4 `--disable-` |
| absolute server path | measured-true | `/tmp/al2/files/broken.mp4` |
| library paths | measured-true (build-time only) | `--libdir=/usr/lib/x86_64-linux-gnu --incdir=...`; no runtime .so paths |
| attacker controls stderr text | measured-false | only heap pointer varies (`0x5e46…` vs `0x629f…`); path fixed by storage; `;&|\`$<>!` and control chars rejected before argv, `-protocol_whitelist file`, absolute path |
| any shared file leaks stderr | measured-false | valid mp4 → 200 PNG; .txt → path only |

### 3. Attacker gain
Exact distro ffmpeg build (`6.1.1-3ubuntu5` + 66 build flags) for CVE matching, storage root path, per-request heap pointer (ASLR), and confirmation that the host runs alist with local storage + ffmpeg thumbnails. No arbitrary bytes, no command injection.

**Verdict:** real but narrow — unauthenticated ffprobe stderr disclosure (version + build flags + storage path) gated on holding a share link to a video-extension file that ffprobe rejects.
