$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
$sid = (Get-LocalUser -Name 'tester').SID.Value
'sid=' + $sid

secedit /export /cfg C:\temp\sec_before.inf /quiet 2>&1 | Out-Null
$inf = Get-Content 'C:\temp\sec_before.inf'
$inf = $inf | ForEach-Object {
  if ($_ -match '^SeBatchLogonRight\s*=') {
    if ($_ -notmatch [regex]::Escape($sid)) { $_ + ',*' + $sid } else { $_ }
  } else { $_ }
}
if (-not ($inf | Where-Object { $_ -match '^SeBatchLogonRight\s*=' })) {
  $idx = ($inf | Select-String -Pattern '^\[Privilege Rights\]' | Select-Object -First 1).LineNumber
  $inf = $inf[0..$idx] + ('SeBatchLogonRight = *' + $sid) + $inf[($idx+1)..($inf.Count-1)]
}
$inf | Set-Content 'C:\temp\sec_after.inf' -Encoding unicode
secedit /configure /db C:\temp\sec.sdb /cfg C:\temp\sec_after.inf /areas USER_RIGHTS /quiet 2>&1 | Out-Null
'secedit rc=' + $LASTEXITCODE
gpupdate /force 2>&1 | Out-Null

Remove-Item 'C:\temp\tester.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_pre /f 2>&1 | Out-Null
$tr = 'cmd.exe /c whoami > C:\temp\tester.out 2>&1 & mkdir C:\ProgramData\Krisp >> C:\temp\tester.out 2>&1 && echo RESULT=CREATED >> C:\temp\tester.out || echo RESULT=DENIED >> C:\temp\tester.out'
schtasks /create /tn lab_pre /tr "$tr" /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn lab_pre 2>&1 | Out-Null
Start-Sleep -Seconds 12

'=== output ==='
Get-Content 'C:\temp\tester.out' -ErrorAction SilentlyContinue
'=== state ==='
'exists=' + (Test-Path C:\ProgramData\Krisp)
if (Test-Path C:\ProgramData\Krisp) {
  $a = Get-Acl C:\ProgramData\Krisp
  'Owner=' + $a.Owner
  foreach ($e in $a.Access) { 'ACE ' + $e.IdentityReference + ' :: ' + $e.FileSystemRights }
}
schtasks /delete /tn lab_pre /f 2>&1 | Out-Null