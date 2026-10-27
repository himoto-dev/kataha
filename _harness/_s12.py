
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
cmds = [
 "cd ~/kc && grep -rn 'manageServersReceivedHandler' src | head",
 "cd ~/kc && grep -rn 'manageServersReceivedHandler' -A 30 src/main/server/serverManager.ts 2>/dev/null | head -50",
 "cd ~/kc && ls src/main | head -40",
]
for c in cmds:
    o,e,s = run(c, timeout=90)
    print("="*22, c[:55], s); print(o[:2200]); print("ERR", e[:150])
