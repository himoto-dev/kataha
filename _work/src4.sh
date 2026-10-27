#!/bin/bash
grep -n "share\|Share" /tmp/ndsrc/server/nativeapi/native_api.go | head -40
echo "=== Share core ==="
ls /tmp/ndsrc/core | grep -i share
sed -n '1,80p' /tmp/ndsrc/core/share.go 2>/dev/null
