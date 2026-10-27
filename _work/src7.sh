#!/bin/bash
echo "=== createFFmpegCommand / buildDynamicArgs / buildTemplateArgs ==="
awk '/func createFFmpegCommand/,0' /tmp/ndsrc/core/ffmpeg/ffmpeg.go | head -160
