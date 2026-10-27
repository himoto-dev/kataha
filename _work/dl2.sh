#!/bin/bash
set -e
mkdir -p ~/nd && cd ~/nd
url=https://github.com/navidrome/navidrome/releases/download/v0.64.2/navidrome_0.64.2_linux_amd64.tar.gz
curl -sSL -o nd.tar.gz "$url"
ls -l nd.tar.gz
tar xzf nd.tar.gz
ls -l
./navidrome --version
