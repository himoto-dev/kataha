#!/bin/bash
tag=$(curl -sSI https://github.com/navidrome/navidrome/releases/latest | tr -d '\r' | awk -F'/tag/' '/^location:/{print $2}')
echo "TAG=$tag"
[ -z "$tag" ] && exit 3
curl -sS -o /tmp/assets.html -w "http=%{http_code}\n" "https://github.com/navidrome/navidrome/releases/expanded_assets/$tag"
grep -o 'href="[^"]*\.tar\.gz"' /tmp/assets.html | head -20
