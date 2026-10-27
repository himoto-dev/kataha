#!/bin/bash
echo "=== consts URLPathPublic ==="
grep -rn "URLPathPublic" /tmp/ndsrc/consts/*.go | head
echo "=== handle_streams.go ==="
cat /tmp/ndsrc/server/public/handle_streams.go
echo "=== handle_shares.go ==="
cat /tmp/ndsrc/server/public/handle_shares.go
