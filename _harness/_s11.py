
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
cmds = [
 "cd ~/kc && grep -n 'initReceivedServer' -A 40 src/main/app/initialize.ts | sed -n '1,80p'",
 "cd ~/kc && grep -rn 'setServers\\|addServer\\|reloadFromConfig' src/main/serverManager.ts | head -20",
 "cd ~/kc && grep -n 'setCurrentServer\\|currentServerId =' src/app/serverViewState.ts | head -20",
]
for c in cmds:
    o,e,s = run(c, timeout=90)
    print("="*22, c[:55], s); print(o[:2500]); print("ERR", e[:150])
