$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
Remove-Item 'C:\temp\w.out' -ErrorAction SilentlyContinue

$tr = 'cmd.exe /c (echo TEST > C:\ProgramData\Krisp\probe.txt) >> C:\temp\w.out 2>&1 && echo WRITE_File=OK >> C:\temp\w.out || echo WRITE_File=DENIED >> C:\temp\w.out'
$tr += ' & (mkdir C:\ProgramData\Krisp\probeDir) >> C:\temp\w.out 2>&1 && echo WRITE_Dir=OK >> C:\temp\w.out || echo WRITE_Dir=DENIED >> C:\temp\w.out'
$tr += ' & (del C:\ProgramData\Krisp\probe.txt) >> C:\temp\w.out 2>&1 && echo DELETE_OwnFile=OK >> C:\temp\w.out || echo DELETE_OwnFile=DENIED >> C:\temp\w.out'
$tr += ' & (echo X > C:\ProgramData\Krisp\probeDir\inner.txt) >> C:\temp\w.out 2>&1 && echo WRITE_Sub=OK >> C:\temp\w.out || echo WRITE_Sub=DENIED >> C:\temp\w.out'

schtasks /delete /tn lab_w /f 2>&1 | Out-Null
schtasks /create /tn lab_w /tr "$tr" /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn lab_w 2>&1 | Out-Null
Start-Sleep -Seconds 8
'=== tester capability ==='
Get-Content 'C:\temp\w.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_w /f 2>&1 | Out-Null
'=== resulting tree ==='
Get-ChildItem 'C:\ProgramData\Krisp' -Recurse -ErrorAction SilentlyContinue | Select-Object FullName, Length | Format-Table -AutoSize | Out-String