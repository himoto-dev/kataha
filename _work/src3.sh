#!/bin/bash
echo "=== nativeapi share handler ==="
ls /tmp/ndsrc/server/nativeapi | head -50
grep -rln "share" /tmp/ndsrc/server/nativeapi | head
echo "=== ---- ==="
sed -n '1,120p' /tmp/ndsrc/server/nativeapi/share.go 2>/dev/null
