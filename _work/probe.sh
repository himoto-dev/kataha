#!/bin/bash
echo "--- api body ---"
curl -sS -o /tmp/api.json -w "http=%{http_code} size=%{size_download}\n" https://api.github.com/repos/navidrome/navidrome/releases/latest
head -c 600 /tmp/api.json; echo
echo "--- plain fetch of releases html ---"
curl -sS -o /tmp/rel.html -w "http=%{http_code} size=%{size_download}\n" https://github.com/navidrome/navidrome/releases/latest
head -c 300 /tmp/rel.html; echo
echo "--- dns ---"
getent hosts api.github.com github.com || echo nodns
