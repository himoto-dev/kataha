import sys, pathlib
from kataha.lab import run, put
put(pathlib.Path(sys.argv[1]).read_bytes(), "/tmp/" + pathlib.Path(sys.argv[1]).name)
o, e, s = run("python3 /tmp/" + pathlib.Path(sys.argv[1]).name, timeout=int(sys.argv[2]) if len(sys.argv) > 2 else 300)
print(o)
print("=== STDERR ===")
print(e[-3000:])
print("=== RC:", s)
