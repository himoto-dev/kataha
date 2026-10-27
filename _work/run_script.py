import sys, pathlib
from kataha.lab import run, put

local = sys.argv[1]
remote = "/tmp/_s.sh"
put(pathlib.Path(local).read_bytes(), remote)
o, e, s = run("bash " + remote, timeout=int(sys.argv[2]) if len(sys.argv) > 2 else 300)
print("=== STDOUT ===")
print(o)
print("=== STDERR ===")
print(e[-4000:])
print("=== RC:", s)
