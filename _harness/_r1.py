
import sys, time
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
o,e,s = run("cd ~/kchartest && rm -f auth.log result_auth.json && setsid xvfb-run -a ./node_modules/.bin/electron main_auth.js --disable-gpu > auth.log 2>&1 < /dev/null & echo LAUNCHED", timeout=60)
print(s, o, e)
time.sleep(22)
o,e,s = run("cd ~/kchartest && echo '--- LOG ---' && cat auth.log && echo '--- RESULT ---' && cat result_auth.json 2>/dev/null | head -80", timeout=60)
print(s); print(o); print("ERR", e[:400])
