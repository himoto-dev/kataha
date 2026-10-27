
import sys, time
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import put, run
for f in ["preload_msg.js", "main_msg.js"]:
    put(open(r"E:\int2Dh\kataha\_harness\%s" % f, "rb").read(), "/home/dsh/kchartest/" + f)
run("chmod +x ~/kchartest/*.sh 2>/dev/null; true")
script = """#!/bin/bash
cd $HOME/kchartest
pkill -f main_msg || true
sleep 1
rm -f msg.log result_msg.json
setsid xvfb-run -a ./node_modules/.bin/electron main_msg.js --disable-gpu > msg.log 2>&1 < /dev/null &
echo LAUNCHED
"""
put(script.encode(), "/home/dsh/kchartest/run_msg.sh")
run("chmod +x ~/kchartest/run_msg.sh")
print(run("~/kchartest/run_msg.sh", timeout=60)[0])
time.sleep(18)
o,_,_ = run("cd ~/kchartest && cat msg.log", timeout=60)
print(o)
