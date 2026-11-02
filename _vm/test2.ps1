$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
$pw = ConvertTo-SecureString $pwPlain -AsPlainText -Force

# 事前に出力を消す（前回の残骸で誤読しないため）
Remove-Item 'C:\temp\tester.out','C:\temp\tester.err' -ErrorAction SilentlyContinue

$inner = 'whoami > C:\temp\tester.out 2>&1; try { New-Item -ItemType Directory -Path C:\ProgramData\Krisp -Force -ErrorAction Stop | Out-Null; "RESULT=CREATED" | Out-File -Append C:\temp\tester.out } catch { "RESULT=DENIED " + $_.Exception.Message | Out-File -Append C:\temp\tester.out }'

$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -Command "' + $inner + '"')
$pri = New-ScheduledTaskPrincipal -UserId 'tester' -LogonType Password -RunLevel Limited
Register-ScheduledTask -TaskName 'lab_pretest' -Action $act -Principal $pri -Password $pwPlain -Force | Out-Null
Start-ScheduledTask -TaskName 'lab_pretest'
Start-Sleep -Seconds 6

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