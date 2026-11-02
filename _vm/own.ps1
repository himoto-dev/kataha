$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
Remove-Item 'C:\temp\own.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_own /f 2>&1 | Out-Null
schtasks /create /tn lab_own /tr 'C:\temp\own.bat' /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn lab_own 2>&1 | Out-Null
Start-Sleep -Seconds 8
'=== result ==='
Get-Content 'C:\temp\own.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_own /f 2>&1 | Out-Null