$ErrorActionPreference = 'Continue'
$pw = ConvertTo-SecureString 'Lab!Test#2026' -AsPlainText -Force
if (-not (Get-LocalUser -Name tester -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name tester -Password $pw -PasswordNeverExpires -Description 'lab non-admin' | Out-Null
    'created: tester'
} else { 'exists: tester' }
Remove-LocalGroupMember -Group 'Administrators' -Member 'tester' -ErrorAction SilentlyContinue
'tester_in_admins=' + [bool](Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object Name -like '*tester')

'=== TEST: can a non-admin create C:\ProgramData\Krisp ? ==='
$cred = New-Object System.Management.Automation.PSCredential('tester', $pw)
$ps = Start-Process -FilePath 'powershell.exe' -Credential $cred -Wait -PassThru -WindowStyle Hidden -ArgumentList @(
  '-NoProfile','-ExecutionPolicy','Bypass','-Command',
  'try { New-Item -ItemType Directory -Path C:\ProgramData\Krisp -Force -ErrorAction Stop | Out-Null; \"RESULT=CREATED\" } catch { \"RESULT=DENIED: \" + $_.Exception.Message }'
) -RedirectStandardOutput 'C:\temp\tester1.out' -RedirectStandardError 'C:\temp\tester1.err'
Get-Content 'C:\temp\tester1.out' -ErrorAction SilentlyContinue
Get-Content 'C:\temp\tester1.err' -ErrorAction SilentlyContinue

'=== resulting state ==='
'exists=' + (Test-Path C:\ProgramData\Krisp)
if (Test-Path C:\ProgramData\Krisp) {
    $a = Get-Acl C:\ProgramData\Krisp
    'Owner=' + $a.Owner
    'Sddl='  + $a.Sddl
    $a.Access | ForEach-Object { '  ' + $_.IdentityReference + ' | ' + $_.FileSystemRights + ' | ' + $_.AccessControlType }
}