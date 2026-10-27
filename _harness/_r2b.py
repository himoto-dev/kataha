
import sys, time
sys.path.insert(0, r"E:\int2Dh\kataha")
from kataha.lab import run
print(run("pgrep -af main_auth.js; echo '---'; ls -la ~/kchartest/auth_parity.log 2>/dev/null", timeout=60))
