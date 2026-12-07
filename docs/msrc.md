# MSRC — how this project makes money on Azure, and what it cannot do alone

*Operator's rules, recorded 2026-10-28. These outrank the technical plan: a finding that cannot survive them is
not worth a round.*

## The five rules

| # | rule | what it changes here |
|---|---|---|
| 1 | **Run patch diffs.** Every second Tuesday the MSRC update fixes code; **the fix shows where the bug was.** This is 横展開, not discovery — it avoids duplicates and lands. | This is the one method that fits a **hermetic** audit. It needs the packages' version history, which is public. |
| 2 | **Spread the class, do not go one deep.** Take one service's bug shape to ten similar services; MSRC treats the same root cause in different services as separate reports. | The five patterns in `RESCAN.md` are exactly a spreading tool. |
| 3 | **Report as Complete from the start** — curl PoC, impact proven at `whoami` level, reproduction steps over video. That is the difference between $4,000 and $40,000. | **This is where the constraint bites — see below.** |
| 4 | **Never submit Moderate.** Azure pays $0 for Moderate. If triage would land Moderate, raise the impact or drop it. | A hardening note is worth **$0** and does not enter the stock as a candidate. |
| 5 | **Know the exclusion list.** Azure pays $0 for URL redirection, cookie replay, subdomain takeover, stack traces, missing HTTP headers, and anything caused by user configuration. | Encode it as a filter so no round is spent on a $0 class. |

## The conflict that has to be named

**Rule 3 requires a PoC that a triager can run against a live service.** This project does not send traffic to
target infrastructure — that rule has held for ninety rounds and is why every claim in the stock is quoted or
logged rather than asserted.

**So the division is: I produce the finding and the exact PoC; the operator runs it.**

```text
I do      read every version, diff them, locate the fix, prove the defect by reading,
          write the curl / httpie reproduction with placeholders for tenant-specific values
operator  runs it in an authorised scope, captures the output, attaches it
```
**A finding without that second step is a candidate, not a report.** They are recorded separately and never
counted as submitted.

## The $0 exclusion filter

**Do not open a lead if it lands in one of these:**

```text
URL redirection / open redirect        cookie replay          subdomain takeover
stack trace exposure                   missing HTTP headers   user-configuration-caused
self-XSS                               clickjacking           rate limiting / DoS
outdated dependency with no exploit    TLS configuration      email spoofing / SPF
```

**And do not open a lead whose ceiling is Moderate** unless the impact can be raised to High first. **A clean
static audit that ends in a hardening note is a $0 outcome** and is recorded as a note, not a candidate.

## What this makes the plan

**Patch diffing first, SDK spelunking second.** The version history of these packages is public and free:

```text
azure-ai-agentserver-core         2.2.0   -> pull 2.0.x, 2.1.x and diff
azure-ai-agentserver-responses    2.3.0   -> same
azure-ai-agentserver-invocations  1.2.0   -> same
changelogs and METADATA carry the release notes; a security fix is usually described as
"validate", "sanitize", "escape", "reject", "limit", "redact" or a CVE
```

**Then spread:** whatever class the diff reveals is applied to every sibling package and to the other Azure
SDKs that ship the same helper.

## What is already known to be $0 here

**Pattern 5 on the storage layer produced 13 sites, 6 request-derived, 5 validated, 1 latent and unreachable.**
That is a hardening note under rule 4. **It stays a note.**

## SCOPE — and why the current target is probably $0

*Operator supplied a scope reading on 2026-10-28. **I could not verify it myself: `microsoft.com/en-us/msrc/bounty*`
and `hackerone.com/microsoft` both returned HTTP 403 to this environment.** So the following is recorded as the
operator's research, not as a measurement of mine, and the distinction matters for everything below.*

| surface | reported status | consequence for this project |
|---|---|---|
| **Azure AI / AI Foundry control plane** — API, RBAC, tenant isolation, auth | **in scope** | where money can exist |
| **hosted agents** — the sandboxed agent runtime | **likely out of scope**, via the *local/VM-restricted agents* exclusion | **my current target is on this side** |
| AI behaviour, hallucination, prompt injection alone | not a vulnerability | never a candidate |
| Copilot UI / model behaviour | different programme (Copilot bounty) | out of this plan |
| sandbox escape | only provable inside a tenant the researcher owns | needs the operator's account |

## What that means, said plainly

**The three packages I pulled are the server framework a customer embeds in their own hosted-agent
container.** `azure-ai-agentserver-core` is literally *"host framework for Azure AI Hosted Agents"*. **If hosted
agents are excluded as local/VM-restricted, then a defect in that framework is a defect inside the customer's own
sandbox — which is the excluded case.**

**And rule 4 already says Moderate pays $0.** Two patterns have produced zero reachable issues. **So the expected
value of continuing to audit these wheels is close to zero, and I would rather say that than fill rounds.**

## The honest arithmetic

```text
SDK audit, continued       may find a real defect; it lands inside the customer's sandbox
                           -> excluded surface, and Moderate is $0 anyway
                           expected value: near zero

Foundry control plane      in scope by the reading above, and it is where tenant isolation
                           and RBAC live - the classes MSRC actually pays for
                           needs: the operator's own subscription for any live proof
```

## The decision this forces

**Do not spend more rounds on the agent-server SDK.** The diff work already running is capped at one round:
**if it produces a High-severity reachable defect it becomes a candidate, and if it produces hardening notes they
are notes and nothing more.**

**The next target should be the in-scope side.** Two ways in, and only one of them is hermetic:

| route | needs | can this project do it |
|---|---|---|
| static audit of Foundry's shipped client surface (SDK, portal bundle, ARM specs, Bicep) | nothing | **yes, today** |
| live testing of tenant isolation / RBAC / IDOR on Foundry | an Azure subscription the operator owns, and the programme rules quoted first | **no — the operator must run it** |

**The second is where $4,000-to-$40,000 lives and it is not something I can execute.** I can write the exact
requests; **someone has to send them from a tenant that is authorised to receive them.**

## The choice: API / admin-console auth flaws, not backend isolation

**Two reasons, and the second is decisive.**

**1. One of them is auditable without a tenant.** The control plane's contract is published — ARM resource-manager
specs, OpenAPI definitions, the shipped client SDKs. **An operation that lacks the authorisation its siblings
declare, or that trusts a resource id from the request body, is visible in the spec before anyone sends a
request.** Backend isolation is only observable by running two tenants against shared infrastructure — **there is
nothing static to read.**

**2. It is the class MSRC pays for**, and the operator's own summary puts auth bypass and tenant separation at
the top while the $0 exclusion list is full of the things that are *not* this.

**What I can and cannot deliver:**

```text
I can      read the published specs and SDKs, find the operation whose authorisation model
           differs from its siblings, and write the exact request that would prove it
I cannot   send that request. Proof needs a tenant the operator owns.
```

**So the deliverable of this phase is a request, not a result — and it is only worth writing if the spec
already shows the gap.**

## What is being read

| artefact | why |
|---|---|
| `Azure/azure-rest-api-specs` — Cognitive Services / AI resource-manager definitions | **the control-plane contract**: every operation, its parameters, and which of them carry a resource id from the body |
| shipped management SDKs (`azure-mgmt-cognitiveservices`, `azure-ai-projects`, `azure-ai-ml`) | the same contract as code, plus the joins a name goes through |

**Patterns 2 and 3 are the ones to apply here:** an operation missing the check its siblings declare, and a
decision that trusts *which resource* while the request chose *which id*.
