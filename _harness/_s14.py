
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
cmds = [
 "cd ~/kc && sed -n '155,200p' src/common/servers/serverManager.ts",
 "cd ~/kc && grep -rn \"ipcMain.handle(\\\"server-added\\|ipcMain.handle('server-added\\|ipcMain.handle(SERVER_ADDED\\|ipcMain.handle(SERVER_DELETED\\|ipcMain.on(SERVER_ADDED\\|ipcMain.on(SERVER_DELETED\" src ; echo EXIT=$?",
 "cd ~/kc && grep -rn 'isValidURL\\|parseURL' src/common/servers/serverManager.ts | head -10",
]
for c in cmds:
    o,e,s = run(c, timeout=90)
    print("="*22, c[:55], "status", s); print(o[:2500]); print("ERR", e[:200])
