# AZURE — method, and the constraint that has to be solved first

## The conflict

**Every target so far was an artefact we could hold:** a git clone, a binary, a shipped bundle. Azure is a
**service** — its behaviour is only observable by sending it requests. **The standing rule is no traffic to the
target's infrastructure**, so the kDrive/lightway method does not transfer, and pretending it does would produce
a plan we cannot execute.

## What can be audited without touching Microsoft's infrastructure

| surface | why it is auditable | what has paid before |
|---|---|---|
| **SDKs** (Python/.NET/JS/Go/Java) | published packages, readable locally | path traversal in a download/unpack helper, credential handling, SSRF via a client-configurable URL |
| **CLI extensions** (`az ...`) | Python wheels, installable locally | command injection via arguments, token leakage to logs, unsafe archive extraction |
| **portal client bundle** | JS served to a browser, same class as any web target | DOM XSS, token handling, postMessage origin checks — **the kChat patterns apply directly** |
| **ARM / Bicep templates and quickstarts** | public repos | secrets in templates, over-permissive role assignments |
| **container images and Helm charts** | pullable | embedded credentials, privileged defaults |
| **API specs (OpenAPI/Swagger)** | public | undocumented endpoints, mass assignment, missing authz described in the spec |
| **`az rest` against YOUR OWN tenant** | your own data, your own identity | cross-tenant IDOR, privilege escalation, confused deputy — **the highest-paying class in cloud** |

**The last row is where the money is, and it is only legal on an account you own.** Everything above it is
hermetic and can start today.

## The five patterns carry over

`RESCAN.md` was written for Electron/C++/Rust, but the shapes are language-independent and Azure clients are
full of them:

| pattern | Azure-shaped instance to look for |
|---|---|
| 1 tautological guard | a credential or token checked against itself; a tenant id compared to a value the caller supplied |
| 2 missing sibling | one operation in an SDK validates a URL/path and its sibling does not; one CLI verb escapes arguments and the rest do not |
| 3 identity vs capability | authorising "which subscription" while trusting "which resource" from the request body |
| 4 dead-branch guard | a validator defined in the SDK that the retry/redirect path never calls |
| 5 concatenation | a resource id or storage path built with `+` / `format!` from a name the service or a peer supplied |

## The discipline that does not change

- **Refutation condition before every measurement.** Three states. No claim without a quote or a log line.
- **Nothing goes to Microsoft's endpoints** except an account's own authenticated calls, and only for APIs the
  programme's rules allow.
- **Microsoft's programme has explicit safe-harbour and testing rules** (HackerOne `microsoft`, and the Azure
  bounty terms). **Those get read and quoted before the first request**, not after. A test that violates them
  is out of scope however good the finding.
- **No DoS, no automation against shared infrastructure, no accessing another tenant's data.** Same exclusions
  as this project has always carried.

## What the first rounds look like

1. **Read the programme scope and rules**, and write the in-scope list into this file with citations.
2. **Identify the service's shipped artefacts** (SDK package names, CLI extension, portal app) and pull them
   locally. That is the equivalent of the `_kd` clone, and it needs no permission.
3. **Apply the five patterns** to those artefacts. Round 1: patterns 2 and 4 on the SDK, because a missing
   validator next to a present one is the shape that has paid most often in this project.
4. **Only then** consider a live test, and only against a tenant the operator owns.

## What is needed to start

```text
the service name              required - the artefacts to pull depend on it
does the operator own an Azure subscription?
   yes  -> the tenant-side row above becomes available after the rules are quoted
   no   -> the audit stays on SDKs, CLI, portal bundle and specs, which is still most of the surface
```
