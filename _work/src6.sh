#!/bin/bash
ls /tmp/ndsrc/core/ffmpeg
echo "=== transcode args ==="
grep -n "args\|Args\|exec.Command\|-i\|ss\|t " /tmp/ndsrc/core/ffmpeg/ffmpeg.go | head -60
echo "=== ---- full buildCommand ---"
sed -n '1,200p' /tmp/ndsrc/core/ffmpeg/ffmpeg.go
