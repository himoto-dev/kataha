$ErrorActionPreference='Continue'
$log='C:\temp\kt2.log'
'=== EDIX lines ==='
Select-String -Path $log -Pattern 'EDIX' -ErrorAction SilentlyContinue | Select-Object -First 12 | ForEach-Object { $t=$_.Line -replace '\s+',' '; $t.Substring(0,[Math]::Min(185,$t.Length)) }
'=== failure ==='
Select-String -Path $log -Pattern 'Return value 3|DriverInstallRun.*returned|InstallDrivers.*fail' -ErrorAction SilentlyContinue | Select-Object -First 6 | ForEach-Object { $t=$_.Line -replace '\s+',' '; $t.Substring(0,[Math]::Min(185,$t.Length)) }