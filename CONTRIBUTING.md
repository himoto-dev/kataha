# Contributing

## The one rule

**A change that adds a claim must add the measurement that supports it.**

If you add a detector, a probe or a finding template, the pull request should show the command you
ran and the output you got. Not a description of what it should do — the output.

## What is welcome

- **New chain link types** in `kataha/core/chain.py` with tests that exercise both the true and the
  false outcome.
- **New probe descriptions** under `kataha/services/`, each with a control.
- **Corrections to existing measurements.** If a recorded result no longer reproduces, that is a bug
  and a valuable one. Open an issue with the command and the current output.
- **Documentation of failure.** A note explaining why an approach does not work is worth as much as
  one explaining why it does, and it costs the next person far less.

## What is not

- Findings without evidence, however plausible.
- Reports copied from a template with the specifics removed.
- Anything that reads other people's data to prove a point.

## Development

```bash
pip install -e .
python -m pytest tests -q
```

Keep `core` free of imports from `ports`, `adapters`, `services` and `cli`. The dependency direction
is enforced by review, and it is the reason the domain model stays testable without a network.

## Commit messages

Say what changed and why it matters. If a commit records a measurement, put the result in the message:
```
chain: record entry as measured_true after 8/8 control runs
```
is better than
```
update chain stuff
```

## Style

Match the surrounding code. Type hints where they clarify. Docstrings that explain *why*, not *what* —
the code already says what.
