

## The vantage point is part of the measurement

Bounty scopes name assets that this host cannot reach, and the first survey folded
them into "dead". Two separate corrections were needed.

**A name that does not resolve is not the same as a name that is filtered.**
`thueringer-foerderportal.eu` and `login.aufbaubank.de` resolve to 185.57.24.17 and
.15, then time out on both 443 and 80. TCP never completes, so nothing was learned
about the host; what was learned is that this vantage point is blocked. The survey
now records `no_dns`, `filtered`, `no_http` and `alive` separately.

**A WAF 403 says nothing about the asset behind it.** Of 47 assets the first
classified sweep called alive, 8 were Cloudflare or S3 refusals:

| class | assets |
|---|---|
| answer | 32 |
| blocked | 8 |
| missing | 6 |
| denied | 1 |
| no response | 8 |

Retrying all eight with a full browser header set (UA, Accept, Accept-Language,
Sec-Fetch-*) changed **none** of them. The block is about the vantage point, not the
request shape, so the honest response is not to chase a bypass but to stop counting
those assets as observed.

The report therefore separates `assessed` (answer or 404 — something was learned about
the host) from `unassessed` (blocked, denied or fault — something was learned about the
request). Coverage numbers use the first.
