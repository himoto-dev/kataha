import sys, base64
sys.path.insert(0, r"E:\\int2Dh\\kataha")
from kataha.lab import run
src = open(sys.argv[1], "r", encoding="utf-8").read()
to = int(sys.argv[2]) if len(sys.argv) > 2 else 600
b64 = base64.b64encode(src.encode()).decode()
o, e, s = run("echo " + b64 + " | base64 -d | bash", timeout=to)
sys.stdout.write(o)
if e:
    sys.stdout.write("\n[stderr]\n" + e)
sys.stdout.write("\n[exit %d]\n" % s)
