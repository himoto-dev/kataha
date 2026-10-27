import sys, pathlib
from kataha.lab import run, put

mode = sys.argv[1]
if mode == "script":
    local, remote = sys.argv[2], "/tmp/_s.sh"
    put(pathlib.Path(local).read_bytes(), remote)
    o, e, s = run("bash " + remote, timeout=int(sys.argv[3]) if len(sys.argv) > 3 else 300)
else:
    o, e, s = run(sys.argv[2], timeout=int(sys.argv[3]) if len(sys.argv) > 3 else 120)
print("=== STDOUT ===")
print(o)
print("=== STDERR ===")
print(e[-4000:])
print("=== RC:", s)
