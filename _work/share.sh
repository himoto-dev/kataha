#!/bin/bash
set -e
B=http://127.0.0.1:4533
TOK=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
echo "TOK=${TOK:0:20}..."
echo "--- songs ---"
curl -s "$B/api/song?_start=0&_end=5" -H "x-nd-authorization: Bearer $TOK" > /tmp/songs.json
python3 - <<'PY'
import json
d=json.load(open('/tmp/songs.json'))
for s in d:
    print(s['id'], s.get('title'), s.get('path'), s.get('suffix'), s.get('size'))
PY
SID=$(python3 -c "import json;print(json.load(open('/tmp/songs.json'))[0]['id'])")
echo "SID=$SID"
echo "--- create share ---"
curl -s -X POST "$B/api/share" -H "x-nd-authorization: Bearer $TOK" -H 'Content-Type: application/json' -d "{\"resourceIds\":[\"$SID\"],\"description\":\"lab\",\"downloadable\":true}" -w "\nrc=%{http_code}\n" | tee /tmp/share.json
echo "--- share html ---"
SHID=$(python3 -c "import json;print(json.load(open('/tmp/share.json'))['id'])" 2>/dev/null || true)
echo "SHID=$SHID"
curl -s -i "$B/share/$SHID" | head -20
echo "--- try streamish endpoints ---"
for p in "/share/$SHID/stream" "/share/$SHID/download" "/share/$SHID/m" "/share/$SHID/1" "/public/share/$SHID"; do
  code=$(curl -s -o /tmp/o.bin -w '%{http_code}' "$B$p")
  echo "$p -> $code ($(stat -c%s /tmp/o.bin) bytes, $(head -c 60 /tmp/o.bin | tr -d '\0' | tr '\n' ' '))"
done
