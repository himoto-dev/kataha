#!/bin/bash
grep -a -iE "scan|flac.flac" /tmp/ndlab/nd.log | tail -15
echo "=== library rescan routes ==="
grep -n "scan\|Scan" /tmp/ndsrc/server/nativeapi/library.go | head -20
