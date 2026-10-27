#!/bin/bash
echo "=== Route declarations ==="
grep -n "Route(" /tmp/ndsrc/server/server.go | head -80
echo "=== public pkg ==="
ls /tmp/ndsrc/server/public
