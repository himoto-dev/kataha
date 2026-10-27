
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import put, run
for f in ["preload_auth.js", "main_auth.js"]:
    data = open(r"E:\int2Dh\kataha\_harness\%s" % f, "rb").read()
    put(data, "/home/dsh/kchartest/" + f)
o,e,s = run("cd ~/kchartest && ls -la preload_auth.js main_auth.js && node --check preload_auth.js && node --check main_auth.js && echo SYNTAX-OK && ./node_modules/.bin/electron --version", timeout=90)
print(s); print(o); print(e)
