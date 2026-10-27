#!/bin/bash
B=http://127.0.0.1:4533
TOK=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
echo "TOK len ${#TOK}"
curl -s "$B/api/song?_start=0&_end=20" -H "x-nd-authorization: Bearer $TOK" > /tmp/songs.json
python3 -c "
import json
for s in json.load(open('/tmp/songs.json')): print('SONG', s['id'], s['title'], s['suffix'], s['bitRate'])
"
