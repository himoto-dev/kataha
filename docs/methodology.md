# Methodology

Four habits. Each one exists because dropping it produced a wrong report.

---

## 1. Three states, not two

Every claim about a system is in exactly one of three states:

| state | meaning | how you get there |
|---|---|---|
| `measured_true` | a test was run and it succeeded | you have the output |
| `measured_false` | a test was run and it failed | you have the output that shows the failure |
| `unmeasured` | nothing was run, or running was not possible | you say so |

The third state is the one that matters. It is not a synonym for false, and it is not a gap to be
closed by reasoning. "The endpoint probably validates the token" is `unmeasured` until someone sends
a bad token and records the response.

**A link becomes `measured_false` only when a measurement shows it fails.** Inferring failure from
the absence of success is how a true finding gets talked out of existence.

---

## 2. Entry first

Measure what the attacker can already do before describing what the vulnerability gives them.

The entry link is boring: "a standard user can create a directory under a path the installer will
later write to." It is also the link that decides whether the rest is real. If the entry is false,
the middle and the sink are fiction, and the cheapest way to avoid writing fiction is to test the
entry before you have written anything else.

**Corollary:** do not read the sink first. Reading the sink first is seductive, because the sink is
the interesting part, and it makes you build an argument backwards from a conclusion you have already
decided you want.

---

## 3. Every probe needs a control that can fail

A measurement without a control is an anecdote with numbers attached.

The control is a run where the same action is taken and the same result does **not** occur, because a
precondition was removed. If you cannot construct that run, you have not identified the precondition,
which means you do not yet understand why the thing worked.

Worked example from a real chain:

| run | result | what it establishes |
|---|---|---|
| replace the file after pre-creating the directory with an inheritable ACE | succeeds | the mechanism works |
| replace the file with no pre-created ACE | **fails, file unchanged** | the ACE is *necessary* |
| swap in a package with no catalog | **fails, exit 1603** | the signature is the boundary |
| swap in a complete signed package | succeeds | the attacker's requirement is precise |

The second row is the control. Without it, the first row proves only that something happened.

---

## 4. Record the source address before the request

If a report has to state where a request came from, that fact must be written down *before* the
request is sent. Reconstructing it afterwards produces a claim you cannot support, and the operator
of the target may reasonably ask.

This is a hard rule and it is enforced in code rather than by intention:

```python
from kataha.tools.netlog import send
send(intent="fetch the vendor installer", url="https://example.invalid/file.exe")
```

`send()` writes the log entry first and refuses to proceed if the write fails. A request that cannot
be attributed is not made.

---

## What this costs

Rounds. A disciplined run spends most of its time proving things it already believes. Of twenty-seven
premises tested in one stretch of work, twenty-seven were refuted — each one a paragraph that would
have gone into a report and been wrong.

That is the point. **A refuted premise is cheaper than a submitted one.**
