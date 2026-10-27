#!/bin/bash
echo "=== api share model ==="
sed -n '1,80p' /tmp/ndsrc/model/share.go
echo "=== api create share ==="
grep -rn "resourceIds\|ResourceIds" /tmp/ndsrc/server/*.go /tmp/ndsrc/model/*.go | head -20
echo "=== stream pkg files ==="
ls /tmp/ndsrc/core/stream
echo "=== transcode cmd ==="
grep -rn "ffmpeg\|args\|exec.Command" /tmp/ndsrc/core/stream/*.go | head -40
