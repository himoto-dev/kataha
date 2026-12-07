# Notifications

When something is found, it is announced here. Three things count as something:

1. a vulnerability confirmed by measurement, not inferred from reading
2. a submission actually filed, with the programme and its reference
3. a correction that overturns a recorded claim

Routine rounds, closed hypotheses and negative results are **not** announced. A channel that
reports every round is a channel nobody reads.

## Where

```text
https://discord.com/api/webhooks/1562192205991383151/cchOtr78hd35psHn-MtUkMrwoaBC3o7bIfPqLAVAt5ghXOjhMmTmrRfAKA4qJvYq4Yej
```

The webhook URL is a **secret**: anyone holding it can post to the channel. It is recorded here
because YG asked for it to be permanent, and `kataha/services/notify.py` reads it from the
environment variable `KATAHA_DISCORD_WEBHOOK` when that is set, falling back to this file's value
only if it is not.

## How

```python
from kataha.services.notify import announce
announce("finding", "Kiteworks Outlook plug-in", "Path traversal in attachment handling, 7.5 high")
```

`announce` refuses to send an empty or unverified message: it takes a `kind` that must be one of
`finding`, `submitted` or `correction`, so a routine round cannot accidentally look like news.
