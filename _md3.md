

## Discovery is gated, and the gate refuses good targets

Certificate transparency turned up 239 in-scope hosts across five apexes:

| programme | apex | names | in scope | new |
|---|---|---|---|---|
| vfs-global | vfsevisa.com | 94 | 90 | 90 |
| vfs-global | onevasco.com | 58 | 55 | 55 |
| superdrug | superdrug.com | 102 | 68 | 68 |
| superdrug | savers.co.uk | 26 | 15 | 15 |
| ezviz | ezviz.com | 13 | 11 | 11 |

The VFS Global names are the ones a researcher would want: `qataruat-app`,
`b2b-auth`, `uat-arms`, `uat-gbr`, `api-ops`. Their policy says "Do not use automated
scanners or tools that generate large amount of network traffic", and EZVIZ's says to
refrain from automated tools entirely. `facts(...).allowed` is false for both, so
156 of those 239 hosts are out of reach for this engine.

That is the correct outcome. The gate exists to be inconvenient.

superdrug's policy is boilerplate with no prohibition, so its 83 hosts were reachable.
Of 34 surveyed at one request per second:

| class | count |
|---|---|
| missing (404) | 17 |
| answer | 8 |
| denied (403) | 3 |
| blocked | 1 |
| filtered / no_dns / error | 5 |

The interesting answers were `appt-uat.healthclinics.superdrug.com` (200, no title),
`gp11022025.superdrug.com` (200, "Superdrug Video GP"), `apps d.superdrug.com`
(400 "Invalid URL") and `ccs.superdrug.com` (403, "SAP Commerce Cloud").
A UAT host answering 200 on the public internet is worth a closer look, and the run
stopped there rather than starting to guess.
