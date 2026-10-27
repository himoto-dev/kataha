#!/bin/bash
B=http://127.0.0.1:4533
TOK=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
echo "--- trigger scan ---"
curl -s -X POST "$B/api/scanner/scan" -H "x-nd-authorization: Bearer $TOK" -w 'rc=%{http_code}\n'
sleep 6
curl -s "$B/api/song?_start=0&_end=10" -H "x-nd-authorization: Bearer $TOK" > /tmp/songs.json
python3 -c "
import json
for s in json.load(open('/tmp/songs.json')): print('SONG', s['id'], s['title'], s['suffix'])
"
FID=$(python3 -c "
import json
d=json.load(open('/tmp/songs.json'))
print([s['id'] for s in d if s['suffix']=='flac'][0])
")
echo "FID=$FID"
echo "--- create share (flac, mp3 128k) ---"
curl -s -X POST "$B/api/share" -H "x-nd-authorization: Bearer $TOK" -H 'Content-Type: application/json'   -d "{\"resourceIds\":\"$FID\",\"description\":\"labshare\",\"format\":\"mp3\",\"maxBitRate\":128,\"downloadable\":true}" -w '\nrc=%{http_code}\n' | tee /tmp/share.json
echo
echo "--- m3u ---"
SHID=$(python3 -c "import json;d=json.load(open('/tmp/share.json'));print(d.get('id',''))" 2>/dev/null)
echo "SHID=$SHID"
curl -s "$B/share/$SHID/m3u" | tee /tmp/share.m3u
echo
curl -s "$B/share/$SHID" -o /tmp/share_index.html -w 'index rc=%{http_code} size=%{size_download}\n'
grep -o '/share/s/[A-Za-z0-9._-]*' /tmp/share_index.html | head -3
