#!/bin/bash
grep -n "scan" /tmp/ndsrc/server/nativeapi/native_api.go | head -20
echo "=== ---- ==="
grep -rn "r.Post\|r.Get" /tmp/ndsrc/server/nativeapi/native_api.go | sed -n '1,40p'
