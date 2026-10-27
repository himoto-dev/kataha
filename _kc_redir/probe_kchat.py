from kataha.lab import run
cmds = [
    "ls -d /home/dsh/*chat* 2>/dev/null",
    "find /home/dsh -maxdepth 4 -type d -name 'src' -path '*chat*' 2>/dev/null | head",
]
for c in cmds:
    o, e, s = run(c)
    print("$", c)
    print(o.strip()[:800], "| ST", s)
