#!/bin/bash
pkill -9 -f navidrome || true
sleep 2
pgrep -af navidrome || echo "no navidrome running"
: > /tmp/ndlab/nd.log
cd ~/nd
nohup ./navidrome --configfile /tmp/ndlab/cfg/nd.toml >/tmp/ndlab/nd.log 2>&1 &
sleep 15
B=http://127.0.0.1:4533
curl -s -o /dev/null -w 'ping=%{http_code}\n' $B/ping
TOK=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s "$B/api/song?_start=0&_end=20" -H "x-nd-authorization: Bearer $TOK" > /tmp/songs.json
python3 -c "
import json
for s in json.load(open('/tmp/songs.json')): print('SONG', s['id'], s['title'], s['suffix'], s['bitRate'])
"
