#!/bin/bash
cd /tmp
rm -rf ndsrc
git clone --depth 1 --branch v0.64.2 https://github.com/navidrome/navidrome.git ndsrc 2>&1 | tail -3
echo "=== share routes ==="
grep -rn "share" /tmp/ndsrc/server/*.go | head -30
echo "=== files ==="
ls /tmp/ndsrc/server/
