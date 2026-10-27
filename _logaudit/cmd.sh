cd /tmp/logaudit
CONAN=~/.conan2/p/log4c8d96931720b16/p
echo "=== try conan log4cplus 2.1.2 (unicode ABI?) ==="
for defs in "-DUNICODE -D_UNICODE" ""; do
  g++ -std=c++17 $defs -I$CONAN/include harness.cpp -L$CONAN/lib -llog4cplus -Wl,-rpath,$CONAN/lib -o harness212 2>/tmp/logaudit/e.txt && { echo "built with: [$defs]"; break; } || echo "failed: [$defs] $(tail -1 /tmp/logaudit/e.txt)"
done
if [ -x harness212 ]; then rm -f client212.log; sed 's#/tmp/logaudit/client.log#/tmp/logaudit/client212.log#' harness.cpp > h212.cpp; g++ -std=c++17 -DUNICODE -D_UNICODE -I$CONAN/include h212.cpp -L$CONAN/lib -llog4cplus -Wl,-rpath,$CONAN/lib -o harness212 && ./harness212 && echo "--- 2.1.2 bytes ---" && xxd client212.log | tail -6 && echo "newlines: $(wc -l < client212.log)  fake: $(grep -c 'FAKE ENTRY' client212.log)"; fi
echo
echo "=== drive.driveId type ==="
sed -n '1,40p' ~/kd/src/libcommonserver/db/dbnode.h 2>/dev/null | head -5
grep -rn "driveId()" ~/kd/src/libcommonserver/../libcore/*.h ~/kd/src/libcommon/utility/types.h 2>/dev/null | head -5
grep -rn "class Drive" ~/kd/src --include=*.h | head -3
