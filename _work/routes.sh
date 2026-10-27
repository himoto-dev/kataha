#!/bin/bash
cd ~/nd
strings -a navidrome | grep -E '^/(share|public|s|app)' | sort -u | head -40
echo "=== share-related route strings ==="
strings -a navidrome | grep -iE 'share.*(stream|download|img|token)|/share/' | sort -u | head -40
echo "=== api share ==="
strings -a navidrome | grep -E 'api/(share|public)' | sort -u | head
