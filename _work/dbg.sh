#!/bin/bash
grep -iE "scan|flac" /tmp/ndlab/nd.log | tail -25
echo "=== library folder config ==="
B=http://127.0.0.1:4533
TOK=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s "$B/api/library" -H "x-nd-authorization: Bearer $TOK" | head -c 800; echo
curl -s -X POST "$B/api/library/1/scan" -H "x-nd-authorization: Bearer $TOK" -w '\nrc=%{http_code}\n' | head -c 400
