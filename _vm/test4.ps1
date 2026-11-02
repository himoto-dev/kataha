$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
$pw = ConvertTo-SecureString $pwPlain -AsPlainText -Force
Remove-Item 'C:\temp\tester.out','C:\temp\tester.err' -ErrorAction SilentlyContinue

'=== group membership ==='
Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue | Where-Object Name -like '*tester' | ForEach-Object { $_.Name }

$cred = New-Object System.Management.Automation.PSCredential('desktop-pjhqfs9\tester', $pw)
try {
  $p = Start-Process -FilePath 'C:\Windows\System32\cmd.exe' -Credential $cred -Wait -PassThru -WindowStyle Hidden -ArgumentList '/c whoami > C:\temp\tester.out 2>&1 & mkdir C:\ProgramData\Krisp 2>>C:\temp\tester.out && echo CREATED >> C:\temp\tester.out || echo DENIED >> C:\temp\tester.out' -ErrorAction Stop
  'started_ok exit=' + $p.ExitCode
} catch {
  'START_FAILED: ' + $_.Exception.Message
}

'=== output ==='
Get-Content 'C:\temp\tester.out' -ErrorAction SilentlyContinue
'=== state ==='
'exists=' + (Test-Path C:\ProgramData\Krisp)
if (Test-Path C:\ProgramData\Krisp) {
  $a = Get-Acl C:\ProgramData\Krisp
  'Owner=' + $a.Owner
  $a.Access | ForEach-Object { '  ' + $_.IdentityReference + ' | ' + $_.FileSystemRights }
}