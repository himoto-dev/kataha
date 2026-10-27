#!/bin/bash
set -x
sudo -n mv /usr/bin/ffmpeg /usr/bin/ffmpeg.real
sudo -n tee /usr/bin/ffmpeg >/dev/null <<'EOF'
#!/bin/sh
printf '%s\0' "$@" >> /tmp/ffmpeg-argv.log
printf '\n--END--\n' >> /tmp/ffmpeg-argv.log
exec /usr/bin/ffmpeg.real "$@"
EOF
sudo -n chmod +x /usr/bin/ffmpeg
ls -l /usr/bin/ffmpeg /usr/bin/ffmpeg.real
rm -f /tmp/ffmpeg-argv.log
mkdir -p /tmp/ndlab/music /tmp/ndlab/data
/usr/bin/ffmpeg.real -hide_banner -loglevel error -f lavfi -i sine=frequency=440:duration=5 -metadata title=TestTone -metadata artist=Lab -y /tmp/ndlab/music/test.mp3
ls -l /tmp/ndlab/music
ffmpeg -version | head -1
which python3 && python3 -V
