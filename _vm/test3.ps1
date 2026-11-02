$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
Remove-Item 'C:\temp\tester.out' -ErrorAction SilentlyContinue

$inner = 'whoami > C:\temp\tester.out 2>&1; try { New-Item -ItemType Directory -Path C:\ProgramData\Krisp -Force -ErrorAction Stop | Out-Null; "RESULT=CREATED" | Out-File -Append C:\temp\tester.out } catch { "RESULT=DENIED " + $_.Exception.Message | Out-File -Append C:\temp\tester.out }'
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -Command "' + $inner + '"')

Register-ScheduledTask -TaskName 'lab_pretest' -Action $act -User 'tester' -Password $pwPlain -RunLevel Limited -Force | Out-Null
$reg = $?
'registered=' + $reg
Start-ScheduledTask -TaskName 'lab_pretest'
Start-Sleep -Seconds 8
'=== task result ==='
(Get-ScheduledTaskInfo -TaskName 'lab_pretest').LastTaskResult
'=== output ==='
Get-Content 'C:\temp\tester.out' -ErrorAction SilentlyContinue
'=== state ==='
'exists=' + (Test-Path C:\ProgramData\Krisp)
if (Test-Path C:\ProgramData\Krisp) {
  $a = Get-Acl C:\ProgramData\Krisp
  'Owner=' + $a.Owner
  'Sddl=' + $a.Sddl
  $a.Access | ForEach-Object { '  ' + $_.IdentityReference + ' | ' + $_.FileSystemRights }
}
Unregister-ScheduledTask -TaskName 'lab_pretest' -Confirm:$false -ErrorAction SilentlyContinue