import sys
from kataha.lab import run

cmd = "sudo -n apt-get update -y >/tmp/apt-update.log 2>&1; echo UPDATE_RC=$?; sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -y ffmpeg curl >/tmp/apt-install.log 2>&1; echo INSTALL_RC=$?; which ffmpeg curl; ffmpeg -version 2>&1 | head -2"
o, e, s = run(cmd, timeout=900)
print(o)
print("STDERR:", e[-2000:])
print("RC:", s)
