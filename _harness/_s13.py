
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
cmds = [
 "cd ~/kc && sed -n '215,275p' src/common/servers/serverManager.ts",
 "cd ~/kc && grep -n 'addServer\\|setServers\\|getCurrentServer' -n src/common/servers/serverManager.ts | head -20",
]
for c in cmds:
    o,e,s = run(c, timeout=90)
    print("="*22, c[:55], s); print(o[:3000]); print("ERR", e[:150])
