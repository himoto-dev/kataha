$ErrorActionPreference='Continue'
$pwPlain='Lab!Test#2026'
Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
'clean=' + (-not (Test-Path C:\ProgramData\Krisp))
schtasks /delete /tn lab_pre4 /f 2>&1 | Out-Null
schtasks /create /tn lab_pre4 /tr 'C:\temp\pre.bat' /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn lab_pre4 2>&1 | Out-Null
Start-Sleep -Seconds 6
'precreated=' + (Test-Path 'C:\ProgramData\Krisp\Drivers\audio\x64')
schtasks /delete /tn lab_pre4 /f 2>&1 | Out-Null
Remove-Item 'C:\temp\byo.log' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_byo /f 2>&1 | Out-Null
schtasks /create /tn lab_byo /tr 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\temp\byowatch.ps1' /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn lab_byo 2>&1 | Out-Null
Start-Sleep -Seconds 3
'watcher_started'
$log='C:\temp\byo_install.log'
Remove-Item $log -ErrorAction SilentlyContinue
$p = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn','/l*v',$log -Wait -PassThru
'install_exit=' + $p.ExitCode
Start-Sleep -Seconds 3
'=== watcher ==='
Get-Content 'C:\temp\byo.log' -ErrorAction SilentlyContinue
'=== staging dir ==='
Get-ChildItem 'C:\ProgramData\Krisp\Drivers\audio\x64' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' ' + $_.Length }
'=== DriverInstallRun in log ==='
if (Test-Path $log) { Select-String -Path $log -Pattern 'DriverInstallRun|InstallDrivers|vmmouse|Return value 3' -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object { $t=$_.Line.Trim(); $t.Substring(0,[Math]::Min(170,$t.Length)) } }
schtasks /delete /tn lab_byo /f 2>&1 | Out-Null