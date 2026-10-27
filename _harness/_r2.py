
import sys, time
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
# parity: no server-added / server-deleted handlers
o,e,s = run("cd ~/kchartest && pkill -f main_auth.js; rm -f auth_parity.log result_auth_parity.json && KC_PARITY=1 KC_OUT=result_auth_parity.json setsid xvfb-run -a ./node_modules/.bin/electron main_auth.js --disable-gpu > auth_parity.log 2>&1 < /dev/null & echo LAUNCHED", timeout=60)
print(s, o)
time.sleep(20)
o,e,s = run("cd ~/kchartest && cat auth_parity.log | grep -v HARNESS_RESULT", timeout=60)
print(o)
o2,_,_ = run("cd ~/kchartest && python3 -c \"import json;d=json.load(open('result_auth_parity.json'));print(json.dumps(d['foreign'],indent=1))\"", timeout=60)
print("--- FOREIGN PROBE ---"); print(o2)
