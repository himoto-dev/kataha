@echo off
set OUT=C:\temp\ver.out
set DST=C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.sys
echo --- %USERNAME% placing a higher-versioned driver --- > %OUT%
for %%A in (%DST%) do echo BEFORE_SIZE=%%~zA >> %OUT%
copy /y "C:\Windows\System32\drivers\iaLPSS2i_I2C_CNL.sys" %DST% >> %OUT% 2>&1
for %%A in (%DST%) do echo AFTER_COPY_SIZE=%%~zA >> %OUT%
icacls %DST% >> %OUT% 2>&1