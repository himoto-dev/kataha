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
