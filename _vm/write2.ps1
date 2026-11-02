$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
Remove-Item 'C:\temp\w.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_w /f 2>&1 | Out-Null
schtasks /create /tn lab_w /tr 'C:\temp\probe.bat' /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-String
schtasks /run /tn lab_w 2>&1 | Out-String
Start-Sleep -Seconds 8
'=== tester capability ==='
Get-Content 'C:\temp\w.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_w /f 2>&1 | Out-Null
'=== tree ==='
Get-ChildItem 'C:\ProgramData\Krisp' -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }