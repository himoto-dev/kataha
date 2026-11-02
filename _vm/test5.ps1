$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'

Add-LocalGroupMember -Group 'Users' -Member 'tester' -ErrorAction SilentlyContinue
'users=' + ((Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue | Where-Object Name -like '*tester').Count)

Remove-Item 'C:\temp\tester.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_pre /f 2>&1 | Out-Null

# cmd.exe で確実に実行し、結果をファイルに残す
$tr = 'cmd.exe /c whoami > C:\temp\tester.out 2>&1 & mkdir C:\ProgramData\Krisp >> C:\temp\tester.out 2>&1 && echo RESULT=CREATED >> C:\temp\tester.out || echo RESULT=DENIED >> C:\temp\tester.out'
schtasks /create /tn lab_pre /tr "$tr" /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-String
schtasks /run /tn lab_pre 2>&1 | Out-String
Start-Sleep -Seconds 10

'=== task status ==='
schtasks /query /tn lab_pre /fo LIST /v 2>&1 | Select-String -Pattern 'Status|Last Result|前回の結果|状態' | Out-String
'=== output ==='
Get-Content 'C:\temp\tester.out' -ErrorAction SilentlyContinue
'=== state ==='
'exists=' + (Test-Path C:\ProgramData\Krisp)
if (Test-Path C:\ProgramData\Krisp) {
  $a = Get-Acl C:\ProgramData\Krisp
  'Owner=' + $a.Owner
  $a.Access | ForEach-Object { '  ' + $_.IdentityReference + ' | ' + $_.FileSystemRights }
}
schtasks /delete /tn lab_pre /f 2>&1 | Out-Null