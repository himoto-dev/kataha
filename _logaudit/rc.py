import sys, os
sys.path.insert(0, r"E:\\int2Dh\\kataha")
from kataha.lab import run
cmd = sys.argv[1]
to = int(sys.argv[2]) if len(sys.argv) > 2 else 180
o, e, s = run(cmd, timeout=to)
sys.stdout.write(o)
if e:
    sys.stdout.write("\n[stderr]\n" + e)
sys.stdout.write("\n[exit %d]\n" % s)
