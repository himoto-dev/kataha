#!/bin/bash
B=http://127.0.0.1:4533
echo "--- login raw ---"
curl -s -i -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}' | head -20
echo "--- createAdmin attempt ---"
curl -s -o /dev/null -w 'createAdmin=%{http_code}\n' -X POST $B/auth/createAdmin -H 'Content-Type: application/json' -d '{"username":"admin","password":"LabPass123!"}'
