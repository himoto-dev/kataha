
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
cmds = [
 "cd ~/kc && sed -n '200,280p' src/main/preload/externalAPI.ts",
 "cd ~/kc && sed -n '360,460p' src/main/preload/externalAPI.ts",
 "cd ~/kc && grep -n 'addEventListener' src/main/preload/externalAPI.ts",
]
for c in cmds:
    o,e,s = run(c, timeout=90)
    print("="*25, c[:60], s); print(o[:3500]); print("ERR", e[:200])
