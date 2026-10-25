

## Policies state requirements, not only prohibitions

Reading a policy for what it forbids is reading half of it.

Infomaniak's programme says the User-Agent must be `Infomaniak-YWH-Bugbounty` for
every request. The engine sent `kataha/0.1` on every probe and had no idea it was
out of compliance. `policyparse.required_user_agent` now reads the mandate, and both
the survey and the posture observer accept a per-programme agent.

The same policies state what they will not pay for, and those exclusions matter more
than the prohibitions when judging a result. Across the programmes opened this round:

| class | programmes excluding it (of 21 HackerOne) |
|---|---|
| clickjacking | 13 |
| best practice | 10 |
| self-XSS | 9 |
| missing security headers | 8 |
| email spoofing (SPF/DKIM/DMARC) | 8 |
| version disclosure | 7 |
| cookie flags | 6 |
| automated scanner output | 4 |

A posture sweep of 21 hosts produced 92 observations, every one of them in a class
that at least some programmes exclude by name. Reporting them would have spent
credibility on findings the programme had already answered. The correct verdict for
those assets is not "clean" and not "92 issues" -- it is "nothing reportable at this
depth".
