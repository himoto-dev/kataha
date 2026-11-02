$ErrorActionPreference='Continue'
$log='C:\temp\kt2.log'
if (-not (Test-Path $log)) { 'LOG MISSING'; exit }
'size=' + (Get-Item $log).Length
'=== KMXCA / driver lines ==='
Select-String -Path $log -Pattern 'KMXCA|InstallDrivers|DriverInstallRun|catalog|signature|Signtool|Authenticode|0x800|error 16|Return value 3' -ErrorAction SilentlyContinue | Select-Object -First 25 | ForEach-Object { $t=$_.Line -replace '\s+',' '; $t.Substring(0,[Math]::Min(200,$t.Length)) }