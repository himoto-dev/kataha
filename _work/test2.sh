#!/bin/bash
pkill -f 'nd/navidrome'; sleep 1
cd ~/nd
nohup ./navidrome --configfile /tmp/ndlab/cfg/nd.toml >>/tmp/ndlab/nd.log 2>&1 &
sleep 10
B=http://127.0.0.1:4533
TOK=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s "$B/api/song?_start=0&_end=10" -H "x-nd-authorization: Bearer $TOK" > /tmp/songs.json
python3 -c "
import json
for s in json.load(open('/tmp/songs.json')): print('SONG', s['id'], s['title'], s['suffix'], s['bitRate'], s['duration'])
"
FID=$(python3 -c "
import json
d=json.load(open('/tmp/songs.json'))
fl=[s['id'] for s in d if s['suffix']=='flac']
print(fl[0] if fl else '')
")
echo "FID=[$FID]"
if [ -n "$FID" ]; then
curl -s -X POST "$B/api/share" -H "x-nd-authorization: Bearer $TOK" -H 'Content-Type: application/json'   -d "{\"resourceIds\":\"$FID\",\"description\":\"labshare\",\"format\":\"mp3\",\"maxBitRate\":64,\"downloadable\":true}" -w '\nrc=%{http_code}\n' | tee /tmp/share.json
fi
