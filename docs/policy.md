# POLICY — how this project files, and what it does while it cannot

*Recorded 2026-10-28 at the operator's instruction. This file outranks any round-level plan.*

## The filing policy

**Bug-bounty submissions are stocked, not filed, while the operator has no passport.**

Every platform in scope requires identity verification (KYC) before a report can be submitted. The
operator does not hold a passport yet, so **no submission can be made today**, for any finding, on any
platform — not because the findings are weak, and not because a destination is unknown.

| rule | statement |
|---|---|
| 1 | **Every finding is carried to a paste-ready submission document and a packet, then stocked.** |
| 2 | **No round is spent trying to submit.** Submitting is blocked on a document, not on work. |
| 3 | **When the passport exists, the stock is filed oldest-first**, and each entry's `submitted_ref` is recorded with the platform's reference id. |
| 4 | **A finding is never dropped for being unsubmittable today.** It is stock, and it waits. |
| 5 | **The stock register (`kataha/knowledge/stock.md`) is the single list.** A finding that is not on it does not exist for filing purposes. |

## What this changes about a round

**The measure of a round becomes: did it add to the stock, or close a surface with evidence.**
Not: did it file something.

**A finding that reaches a paste-ready document counts as delivered** even while it sits unfiled, because
the only remaining step is an administrative one the operator must do personally.

## What must never happen

- **A finding is not deleted, downgraded or forgotten because it cannot be filed.**
- **A destination's field shape is never invented** to make a packet look ready.
- **A round is never reported as "nothing happened" because submission was impossible.**

## Standing facts this policy depends on

```text
operator identity document   not held (passport), as of 2026-10-28
platforms in scope           YesWeHack, Intigriti, GitHub Security Advisories
Intigriti concurrency limit  1 simultaneous submission
stocked findings             12, listed in kataha/knowledge/stock.md
```
