# Measurement

This document describes what counts as a measurement here and how results are recorded. The record
itself lives outside the repository, because it names targets.

---

## What counts

A measurement is **a command that was run and the output it produced**. Not a description of a test,
not an expectation, not a citation — the command and the output.

```text
$ sc.exe start example
SERVICE_NAME: example
        TYPE               : 1  KERNEL_DRIVER
        STATE              : 4  RUNNING
```

That is a measurement. "`sc start` should work as SYSTEM" is not.

---

## How it is recorded

Each link in a chain stores:

| field | content |
|---|---|
| `state` | `measured_true` / `measured_false` / `unmeasured` |
| `evidence` | the command, the output, and the environment it ran in |
| `control` | the run that would fail if the precondition were removed |

A link with a state but no evidence is rejected by the store. A link with evidence but no control is
accepted and flagged, because sometimes a control is impossible and refusing to record the result is
worse than recording it with a warning.

---

## What the controls look like

The pattern is always the same shape: **do the thing twice, once with the precondition and once
without it, and require the results to differ.**

Three real examples, with the identifying details removed:

### Replacing a file that a privileged process will consume

| run | result | establishes |
|---|---|---|
| pre-create the directory with an inheritable ACE, then replace the file | replaced | the mechanism works |
| replace the file with no pre-created ACE | **not replaced, size unchanged** | the ACE is necessary |
| attach the ACE but do not replace | no effect | the replacement is what matters |

The middle row is what makes the first row mean something.

### Accepting a signed artifact versus an unsigned one

| run | result | establishes |
|---|---|---|
| supply a complete signed package | accepted, installed | the path works |
| supply a structurally valid **unsigned** package | **rejected, error 1603** | the signature is the boundary |
| supply nothing | no-op | the package is what triggers it |

Without the second row the conclusion would have been "the attacker can install anything", which is
false and would have been refuted on first contact.

### Repeating a timing-dependent result

A race that succeeds once is an anecdote. The same race was run eight times from a clean state and
recorded as a table:

```text
run  precondition  outcome
1    present       success
...
8    present       success
```

**8/8 with identical parameters after each run is a measurement.** 1/1 is not.

---

## What is never recorded as measured

- A result obtained against a system outside the programme's scope.
- A result whose source address was not written down before the request.
- A result that cannot be reproduced by a second command run.
- Anything inferred from the absence of an observable.

That last one is the most common failure and the most expensive. Silence is not a measurement of
anything except silence.

---

## The cost, stated honestly

In one stretch of work, twenty-seven premises were tested and twenty-seven were refuted. Each was a
paragraph that would otherwise have gone into a report and been wrong.

**A refuted premise is cheaper than a submitted one.** That sentence is the whole document.
