
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
cmds = [
 "cd ~/kc && sed -n '280,360p' src/main/preload/externalAPI.ts",
 "cd ~/kc && grep -n 'updateTeamsHandler' -A 25 src/main/app/initialize.ts | head -60",
 "cd ~/kc && grep -n 'updateTeams' -A 20 src/main/views/serversSidebar.ts | head -50",
 "cd ~/kc && grep -n 'reset\\b\\|reset =\\|reset()' -n src/main/tokenManager.ts | head -20; echo ---; grep -n 'handleRevokeToken' -A 20 src/main/tokenManager.ts | head -40",
]
for c in cmds:
    o,e,s = run(c, timeout=90)
    print("="*25, c[:60], s); print(o[:3000]); print("ERR", e[:200])
