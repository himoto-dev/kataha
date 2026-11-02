$ErrorActionPreference = 'Continue'
'=== install over the pre-created tree ==='
$log = 'C:\temp\inst2.log'
Remove-Item $log -ErrorAction SilentlyContinue
$p = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn','/l*v',$log -Wait -PassThru
'msiexec_exit=' + $p.ExitCode
Start-Sleep -Seconds 2

'=== files landed ==='
Get-ChildItem 'C:\ProgramData\Krisp\Drivers\audio\x64' -ErrorAction SilentlyContinue | ForEach-Object { 'FILE ' + $_.Name + ' ' + $_.Length }

'=== ACL of KrispAudio.sys (did it inherit tester FullControl?) ==='
$f = 'C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.sys'
if (Test-Path $f) {
  $a = Get-Acl $f
  'Owner=' + $a.Owner
  $a.AccessToString
} else { 'ABSENT' }