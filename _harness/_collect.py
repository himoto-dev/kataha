
import sys
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import get, run
for f in ["result_auth.json","result_auth_parity.json","result_msg.json"]:
    try:
        d = get("/home/dsh/kchartest/" + f)
        open(r"E:\int2Dh\kataha\_harness\%s" % f, "wb").write(d)
        print("saved", f, len(d))
    except Exception as ex:
        print("MISS", f, ex)
print(run("pkill -f 'electron main_' ; sleep 1; pgrep -af main_ | head -3; echo CLEANED", timeout=60)[0])
