@echo off
set OUT=C:\temp\pre.out
echo --- pre-create as %USERNAME% --- > %OUT%
mkdir C:\ProgramData\Krisp 2>>%OUT%
mkdir C:\ProgramData\Krisp\Drivers 2>>%OUT%
mkdir C:\ProgramData\Krisp\Drivers\audio 2>>%OUT%
mkdir C:\ProgramData\Krisp\Drivers\audio\x64 2>>%OUT%
if exist C:\ProgramData\Krisp\Drivers\audio\x64 (echo MKDIR=OK >> %OUT%) else (echo MKDIR=FAILED >> %OUT%)
rem give ourselves an inheritable FullControl so everything created inside inherits it
icacls C:\ProgramData\Krisp\Drivers\audio\x64 /grant "%USERNAME%:(OI)(CI)F" >> %OUT% 2>&1
icacls C:\ProgramData\Krisp\Drivers\audio\x64 >> %OUT% 2>&1