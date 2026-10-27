
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
cmds = [
 "cd ~/kc && grep -n '' src/main/windows/kmeetCallWindow.ts | sed -n '178,200p'",
 "cd ~/kc && grep -n 'nodeIntegration\\|contextIsolation\\|webSecurity\\|load-server-url' src/main/windows/kmeetCallWindow.ts",
 "cd ~/kc && sed -n '20,45p' src/common/config/buildConfig.ts",
 "cd ~/kc && grep -n 'getCurrentServer' -A 8 src/app/serverViewState.ts | head -30",
 "cd ~/kc && sed -n '165,182p' src/main/preload/externalAPI.ts",
]
for c in cmds:
    o,e,s = run(c, timeout=90)
    print("="*20, c[:55], s); print(o[:1800]); print("ERR", e[:150])
