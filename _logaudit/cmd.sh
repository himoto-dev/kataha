cd ~/kd
grep -rln -i "zip" src | head -30
echo "=== ---- ==="
grep -rn -i ".log|LOGFILE_EXT" src/libcommonserver/log/customrollingfileappender.cpp | head -20
echo "=== LOGFILE_EXT def ==="
grep -rn "LOGFILE_EXT" src --include=*.h --include=*.cpp | head -5
