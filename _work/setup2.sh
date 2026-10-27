#!/bin/bash
set -x
# add a flac source so a transcode is required
/usr/bin/ffmpeg.real -hide_banner -loglevel error -f lavfi -i sine=frequency=660:duration=8 -metadata title=FlacTone -metadata artist=Lab -y /tmp/ndlab/music/flac.flac
ls -l /tmp/ndlab/music
pkill -f 'nd/navidrome' || true
sleep 1
cd ~/nd
nohup ./navidrome --configfile /tmp/ndlab/cfg/nd.toml >/tmp/ndlab/nd.log 2>&1 &
sleep 8
B=http://127.0.0.1:4533
TOK=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s "$B/api/song?_start=0&_end=10" -H "x-nd-authorization: Bearer $TOK" > /tmp/songs.json
python3 -c "
import json
for s in json.load(open('/tmp/songs.json')): print(s['id'], s['title'], s['suffix'])
"
