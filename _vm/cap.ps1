$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
'=== ACL of the x64 staging dir ==='
(Get-Acl 'C:\ProgramData\Krisp\Drivers\audio\x64').AccessToString
Remove-Item 'C:\temp\cap.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_cap /f 2>&1 | Out-Null
schtasks /create /tn lab_cap /tr 'C:\temp\cap.bat' /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn lab_cap 2>&1 | Out-Null
Start-Sleep -Seconds 8
'=== capability result ==='
Get-Content 'C:\temp\cap.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_cap /f 2>&1 | Out-Null