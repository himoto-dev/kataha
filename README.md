# kataha

A vulnerability research engine built around one rule: **nothing is claimed until it has been measured.**

Most vulnerability research produces prose. This produces a ledger. Every finding is a *chain* of
links, each link carries a state — `measured_true`, `measured_false`, or **`unmeasured`** — and a
chain is not scoreable while any link is unmeasured. A link is only marked false when a measurement
shows that it fails. Absence of evidence is recorded as absence of evidence.

---

## Why

Two reports closed as *Informative* on the same programme changed how this works. Both had plausible
prose. Both had a link the author never tested. The rule since then is absolute: **a finding that
cannot point at a measurement is not a finding.** The engine exists to make that rule mechanical
rather than a matter of discipline.

---

## Concepts

### The chain

A finding is a chain of links, ordered from the attacker's starting position to the thing that
actually matters:

```text
ENTRY  ──►  MIDDLE  ──►  SINK
```

- **ENTRY** — what the attacker can already do, with no assumptions. Usually "a standard user can
  perform action X". This is measured first, always.
- **MIDDLE** — the step the vulnerability contributes. A privilege boundary crossed, a file replaced,
  a check skipped.
- **SINK** — the consequence: code executed, data read, a decision influenced.

Each link has a state and an evidence record. `chain.scoreable()` is false until every link is true.

### Entry-first

The entry link is measured before the sink is even described. This is not stylistic. If the entry is
false, everything downstream is fiction, and the cheapest way to avoid writing fiction is to test the
entry first.

### Controls

Every measurement is paired with a control that *can fail*. Replacing a file is meaningless unless
the same replacement fails when the precondition is removed. A measurement without a control is an
anecdote.

### Three states, never two

`unmeasured` is a first-class value. It is not a polite way of saying false, and it is not a
placeholder to be filled in with reasoning. It means: nobody has looked, or looking was not possible.

---

## Install

Python 3.11 or newer. No third-party dependencies.

```bash
pip install -e .
kataha --version
python -m pytest tests -q
```

---

## Commands

```text
kataha chain       chains of measured links: add, measure, next, audit, show
kataha cve         advisory corpus: ingest, inspect, analog
kataha enum        passive host enumeration and takeover assessment
kataha hunt        scope-driven reconnaissance
kataha store       findings ledger: import, curate, status
kataha surface     attack surface extraction (subdomains, endpoints, JS)
kataha probe       individual probe descriptions, run individually
kataha pipeline    finding stages and the evidence gate
kataha firmdiff    firmware / artifact diffing
```

`h1ops` is a separate entry point for the HackerOne workflow layer.

### Working with chains

```bash
kataha chain add   --id example --entry "standard user can create the staging directory"
kataha chain measure --id example --link entry --state measured_true --evidence "…"
kataha chain show  --id example
kataha chain audit --id example          # refuses to score while anything is unmeasured
```

---

## Layout

```text
kataha/
  core/        domain model: chain, findings, cvss, policy, taxonomy, budget
  ports/       interfaces: feed, platform, sandbox, store
  adapters/    implementations of those ports
  services/    orchestration: scanner, pipeline, reporting
  cli/         command-line entry points
  tools/       shared utilities
  util/        small helpers
  knowledge/   lessons learned, encoded so they can be applied rather than remembered
  lab.py       execution against an isolated lab host over SSH
h1ops/         HackerOne workflow layer
tests/         unit and integration tests
docs/          architecture, measurement rules, policy, lab setup
```

The dependency direction is `core ← ports ← adapters`, with `services` composing them and `cli`
exposing them. `core` imports nothing from the rest of the package.

---

## Measurement rules

The full set is in [docs/measurement.md](docs/measurement.md). The three that matter most:

1. **Record the source address before every outbound request.** If a report needs to state where a
   request came from, it must have been written down before the request, not reconstructed after.
2. **Every probe needs a control that can fail.** If the control cannot fail, the probe proves
   nothing.
3. **Do not read other people's data.** Stop at the proof, not at the demonstration.

---

## Scope

This is a research framework. It performs no scanning, probing or testing on its own. Targets,
credentials and authorisation are supplied by the operator, and using it against systems without
permission is neither supported nor intended.

---

## Licence

MIT. See [LICENSE](LICENSE).
