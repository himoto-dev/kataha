#!/bin/bash
pkill -f 'nd/navidrome' || true
sleep 1
rm -rf /tmp/ndlab/data /tmp/ndlab/cfg
mkdir -p /tmp/ndlab/data /tmp/ndlab/cfg
cd ~/nd
cat > /tmp/ndlab/cfg/nd.toml <<'EOF'
MusicFolder = "/tmp/ndlab/music"
DataFolder = "/tmp/ndlab/data"
Address = "127.0.0.1"
Port = 4533
ScanInterval = "0"
EnableSharing = true
EnableExternalServices = false
LogLevel = "debug"
EOF
nohup ./navidrome --configfile /tmp/ndlab/cfg/nd.toml >/tmp/ndlab/nd.log 2>&1 &
sleep 8
curl -s -o /dev/null -w "ping=%{http_code}\n" http://127.0.0.1:4533/ping || echo pingfail
grep -i -E "unknown|invalid config|external" /tmp/ndlab/nd.log | head -5
curl -s -X POST http://127.0.0.1:4533/auth/createAdmin -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' -w "\ncreateAdmin=%{http_code}\n"
