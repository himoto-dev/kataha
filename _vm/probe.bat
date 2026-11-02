@echo off
echo --- probe as %USERNAME% --- > C:\temp\w.out
echo TEST > C:\ProgramData\Krisp\probe.txt 2>>C:\temp\w.out
if exist C:\ProgramData\Krisp\probe.txt (echo WRITE_File=OK >> C:\temp\w.out) else (echo WRITE_File=DENIED >> C:\temp\w.out)
mkdir C:\ProgramData\Krisp\probeDir 2>>C:\temp\w.out
if exist C:\ProgramData\Krisp\probeDir (echo WRITE_Dir=OK >> C:\temp\w.out) else (echo WRITE_Dir=DENIED >> C:\temp\w.out)
echo X > C:\ProgramData\Krisp\probeDir\inner.txt 2>>C:\temp\w.out
if exist C:\ProgramData\Krisp\probeDir\inner.txt (echo WRITE_Sub=OK >> C:\temp\w.out) else (echo WRITE_Sub=DENIED >> C:\temp\w.out)
del C:\ProgramData\Krisp\probe.txt 2>>C:\temp\w.out
if exist C:\ProgramData\Krisp\probe.txt (echo DELETE=DENIED >> C:\temp\w.out) else (echo DELETE=OK >> C:\temp\w.out)