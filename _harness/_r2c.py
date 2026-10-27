
import sys, time
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import put, run
script = """#!/bin/bash
cd $HOME/kchartest
pkill -f main_auth || true
sleep 1
rm -f auth_parity.log result_auth_parity.json
KC_PARITY=1 KC_OUT=result_auth_parity.json setsid xvfb-run -a ./node_modules/.bin/electron main_auth.js --disable-gpu > auth_parity.log 2>&1 < /dev/null &
echo LAUNCHED
"""
put(script.encode(), "/home/dsh/kchartest/run_parity.sh")
run("chmod +x ~/kchartest/run_parity.sh")
o,e,s = run("~/kchartest/run_parity.sh", timeout=60)
print("launch", s, o, e)
time.sleep(20)
o,e,s = run("cd ~/kchartest && grep -v HARNESS_RESULT auth_parity.log", timeout=60)
print("LOG", s); print(o)
