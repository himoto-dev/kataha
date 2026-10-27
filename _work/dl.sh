#!/bin/bash
set -x
mkdir -p ~/nd && cd ~/nd
url=$(curl -sL https://api.github.com/repos/navidrome/navidrome/releases/latest | grep -o 'https://[^"]*linux_amd64[^"]*\.tar\.gz' | head -1)
echo "URL=$url"
if [ -z "$url" ]; then
  curl -sL https://api.github.com/repos/navidrome/navidrome/releases/latest | grep -o '"browser_download_url": "[^"]*"' | head -40
  exit 3
fi
curl -sL -o navidrome.tar.gz "$url"
ls -l navidrome.tar.gz
tar xzf navidrome.tar.gz
ls -l
