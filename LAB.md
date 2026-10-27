# The lab VM

YG provisioned an Ubuntu server in a VM on 2026-10-28 as a place where **anything may be
done**, with root available. This file records what it is, what it changes, and the rules for
using it.

## The machine

```text
host        192.168.182.151
user        dsh   (uid 1000, groups: adm cdrom sudo dip plugdev lxd)
auth        SSH key  _lab_key  (3072-bit RSA, gitignored)
            passwordless sudo via /etc/sudoers.d/90-kataha-lab
OS          Ubuntu 24.04.5 LTS
kernel      6.8.0-147-generic  x86_64
cpu         2 cores
ram         7.9 GB
disk        48 GB, 39 GB free on /
```

Access goes through `kataha/lab.py` and nothing else, so the address and credentials live in one
place:

```python
from kataha.lab import run, sudo, put, get
run("uname -a")      # (stdout, stderr, exit_status)
sudo("nproc")        # as root
```

## What this changes

For 182 rounds the project measured only what could be observed **from outside**: HTTP responses,
published source, static reading. Every finding was a claim about code that was never executed.

```text
before   read the source, reason about the defect, submit a claim
now      read the source, build it, run it, make the defect happen, then submit
```

**The gap this closes is the one that mattered most.** Of eleven findings across two phases, none
was ever confirmed by a programme. A lab turns "this looks wrong" into "this is wrong, here is the
crash, here is the version".

## What it makes possible

| capability | why it was impossible before |
|---|---|
| build in-scope open-source targets | no toolchain, no Linux |
| run their test suites | same |
| **fuzz their parsers** | needs a compiler, a harness, and a machine that may crash |
| reproduce a known CVE | needs the vulnerable version running |
| verify a finding end to end before submitting | needs the software to execute |
| instrument with sanitizers | needs ASan/UBSan builds |

## Rules for using it

1. **The VM is mine; the internet is not.** Anything done inside 192.168.182.151 is authorised by
   YG. Anything done from it toward a third party is bound by the same programme rules as before.
2. **No outbound attacks from the lab.** The lab is for building, running and crashing software
   locally. It is not a launch platform, and using it as one would put YG's network on the wrong
   side of every programme's rules.
3. **Do not fetch the lab's own vulnerabilities and call them findings.** The VM's kernel is not an
   in-scope target. A defect found in Ubuntu 24.04 is a defect in Ubuntu, and Ubuntu is not who
   pays.
4. **Every measurement still follows the seven steps.** The lab makes step 4 stronger; it does not
   remove steps 1 to 3.

## What to do with it first

The in-scope targets already on disk are the natural first subjects, because their rules are
already read and their scope is already confirmed:

| target | language | what the lab adds |
|---|---|---|
| `Infomaniak/desktop-kDrive` | C++/Qt, 113,687 lines | build it, fuzz the server-response parsers |
| `expressvpn/lightway` | Rust, 39,391 lines | `cargo test`, `cargo-fuzz` (DoS excluded by rule) |
| `swisspost-evoting/crypto-primitives` | Java | already ran 9,551 tests on Windows |

**kDrive is the strongest candidate**: 113k lines of C++ that parses server-supplied metadata and
writes to the local filesystem, with a $3,500 critical bounty, and its rules exclude symlink
traversal — which tells me path handling was already considered, and narrows what is left.
