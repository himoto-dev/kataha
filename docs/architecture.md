# Kataha Architecture

Kataha is a vulnerability research engine. Bounty platforms are an *input*, not
the subject: they tell us where a finding can be sold, they do not tell us what
to look for. The looking is done by the pattern machinery in `core`.

## 1. Layering rule

Dependencies point inward only.

    cli  ->  services  ->  ports  <-  adapters
                    \->  core  <->  util

* **core** depends on nothing but the standard library. It holds the domain:
  what a pattern is, what a finding is, how a target is scored. If a change
  needs an import from `adapters`, the change is in the wrong layer.
* **ports** are `typing.Protocol` definitions plus dataclasses. They describe
  what the engine needs, never how it is obtained.
* **adapters** implement ports. They are the only code allowed to do I/O:
  HTTP, SQLite, SSH, subprocess, filesystem.
* **services** are use-cases. They orchestrate ports and own transaction
  boundaries. No service imports a concrete adapter.
* **cli** parses arguments and calls one service. No logic beyond wiring.

The point of this rule is that a new platform, a new advisory source, or a new
sandbox is one file in `adapters/` plus a line of wiring in `cli/`. Nothing in
`core/` or `services/` moves.

## 2. Directory contract

    kataha/
      core/          domain: models, taxonomy, scoring        (no I/O)
      ports/         protocols + dataclasses                  (no I/O)
      adapters/      sqlite, http feeds, platforms, sandbox   (all I/O)
        store/       hunt state and CVE corpus, separate DBs
        feeds/       NVD, GHSA, cache layer
        platforms/   hackerone, bugcrowd, intigriti, yeswehack
        sandbox/     local and ssh-vm execution
      services/      triage, analog, hunt, measure, report    (orchestration)
      cli/           one module per command group
      util/          cache, git, process, text helpers
    data/            shipped static data (patterns.yaml, platforms.yaml)
    tests/
      unit/          pure, fast, no network, no filesystem writes
      integration/   sqlite + local sandbox, no network
      fixtures/      recorded advisory JSON, tiny repos
    state/           runtime databases          (gitignored)
    runs/            measurement artifacts      (gitignored)
    drafts/          advisory deliverables      (committed)
    reports/         agent reports              (committed)

Each directory holds one kind of thing. A file that does two kinds belongs in
two files.

## 3. Migration posture (strangler)

`h1ops/` is the legacy package: 27 flat modules, 30 engine modules, and 1000+
throwaway scripts at the repository root. It is not rewritten in place.

* `kataha/` is built alongside and takes over one capability at a time.
* A capability moves only when its replacement has a test that the legacy code
  would also pass.
* Root-level scripts are disposable probes. They are never imported. As a
  capability lands in `kataha/`, its probes are deleted, not ported.

The migration is done when `kataha/` covers every path that `cli` reaches and
`h1ops/` has no inbound imports. `python -m kataha.cli.migrate --check` reports
the current count.

## 4. Naming

* Patterns: `snake_case` keys in `core/taxonomy.py`, stable forever. They appear
  in database rows and in briefs, so renaming one is a migration.
* Adapters: named after the concrete thing (`nvd`, `ghsa`, `hackerone`), not after
  the port they implement.
* Services: verb-shaped (`triage`, `analyze`, `measure`), one public function
  each, named after the use-case.
* Tests: mirror the module path. `tests/unit/test_taxonomy.py` tests
  `core/taxonomy.py`.

## 5. Data ownership

| Store | Owns | Rebuildable |
| --- | --- | --- |
| `state/hunt.db` | findings, evidence, submissions | no |
| `state/cve.db` | advisory corpus, pattern index, analog targets | yes |

`cve.db` is derived data: deleting it costs a re-ingest, nothing else. That is
why it lives apart from hunt state. Never write a finding into `cve.db`, and
never let a hunt transaction depend on the corpus being present.

## 6. Invariants worth enforcing in code

1. Every reported finding carries a **measured reproduction** and an
   **independently verified reachability**. A candidate without reachability is
   stored with `status='candidate'` and never counted as a finding.
2. Every claim about a version range cites the git evidence used to derive it.
3. Every rejection records its reason, so precision is computable.
4. A harness that produces zero findings must prove it can produce a positive
   control. A silent harness is a bug in the harness, not a clean target.
