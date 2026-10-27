#!/bin/bash
# start navidrome fresh on 127.0.0.1:4533
pkill -f 'nd/navidrome' || true
sleep 1
rm -rf /tmp/ndlab/data/* /tmp/ndlab/cfg 2>/dev/null
mkdir -p /tmp/ndlab/data /tmp/ndlab/cfg
cd ~/nd
ND_CONFIGFILE=/tmp/ndlab/cfg/nd.toml
cat > $ND_CONFIGFILE <<'EOF'
MusicFolder = "/tmp/ndlab/music"
DataFolder = "/tmp/ndlab/data"
Address = "127.0.0.1"
Port = 4533
ScanInterval = "0"
EnableSharing = true
LogLevel = "debug"
EOF
nohup ./navidrome --configfile $ND_CONFIGFILE >/tmp/ndlab/nd.log 2>&1 &
echo started $!
sleep 6
curl -s -o /dev/null -w "ping=%{http_code}\n" http://127.0.0.1:4533/ping
tail -30 /tmp/ndlab/nd.log
