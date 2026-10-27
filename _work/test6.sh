#!/bin/bash
set -u
B=http://127.0.0.1:4533
TOK=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
FID=3BUvl5qp51nLPlsapzX56V
echo "--- create share A (string resourceIds) ---"
curl -s -X POST "$B/api/share" -H "x-nd-authorization: Bearer $TOK" -H 'Content-Type: application/json'   -d "{\"resourceIds\":\"$FID\",\"description\":\"lab A\"}" -w '\nrc=%{http_code}\n' | tee /tmp/shareA.json
echo
SHID_A=$(python3 -c "import json;print(json.load(open('/tmp/shareA.json')).get('id',''))")
echo "SHID_A=$SHID_A"
echo "--- m3u for A ---"
curl -s "$B/share/$SHID_A/m3u" | tee /tmp/a.m3u
echo
