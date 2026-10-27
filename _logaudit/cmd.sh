cd ~/kd
echo "=== does CustomRollingFileAppender override append/format? ==="
grep -n "append\|formatMessage\|replace\|\\.erase\|sanitiz\|strip" src/libcommonserver/log/customrollingfileappender.cpp | head -20
echo "=== any newline sanitization near logging anywhere? ==="
grep -rn "replace.*\\\\n\|\\\\n.*replace\|sanitiz\|escapeLog\|stripNewline" src/libcommonserver src/libcommon/log src/libsyncengine --include=*.cpp --include=*.h | head -20
echo "=== confirm DriveId int64_t ==="
grep -n "using DriveId" src/libcommon/utility/types.h
