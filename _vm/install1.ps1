$ErrorActionPreference = 'Continue'
'=== clean baseline: remove the tester-created tree ==='
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
'exists_before=' + (Test-Path C:\ProgramData\Krisp)

'=== install as administrator ==='
$log = 'C:\temp\inst.log'
Remove-Item $log -ErrorAction SilentlyContinue
$p = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn','/l*v',$log -Wait -PassThru
'msiexec_exit=' + $p.ExitCode
Start-Sleep -Seconds 3

'=== what landed ==='
'krisp_exists=' + (Test-Path C:\ProgramData\Krisp)
if (Test-Path C:\ProgramData\Krisp) {
  Get-ChildItem 'C:\ProgramData\Krisp' -Recurse -ErrorAction SilentlyContinue | ForEach-Object { 'FILE ' + $_.FullName + ' ' + $_.Length }
  '--- ACL: C:\ProgramData\Krisp ---'
  (Get-Acl 'C:\ProgramData\Krisp').AccessToString
  '--- AreAccessRulesProtected=' + (Get-Acl 'C:\ProgramData\Krisp').AreAccessRulesProtected
}