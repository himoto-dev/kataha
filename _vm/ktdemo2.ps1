$ErrorActionPreference='Continue'
$pw='Lab!Test#2026'
sc.exe stop ktapi 2>&1 | Out-Null; sc.exe delete ktapi 2>&1 | Out-Null
Remove-Item 'C:\Windows\System32\drivers\ktapi.sys' -Force -ErrorAction SilentlyContinue
Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
'clean=' + (-not (Test-Path 'C:\ProgramData\Krisp'))
schtasks /delete /tn k1 /f 2>&1 | Out-Null
schtasks /create /tn k1 /tr 'C:\temp\pre.bat' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn k1 2>&1 | Out-Null
Start-Sleep -Seconds 6
schtasks /delete /tn k1 /f 2>&1 | Out-Null
schtasks /delete /tn k2 /f 2>&1 | Out-Null
schtasks /create /tn k2 /tr 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\temp\ktwatch2.ps1' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn k2 2>&1 | Out-Null
Start-Sleep -Seconds 2
$log='C:\temp\kt2.log'
Remove-Item $log -ErrorAction SilentlyContinue
$p = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn','/l*v',$log -Wait -PassThru
'install_exit=' + $p.ExitCode
Start-Sleep -Seconds 3
'--- staging ---'
Get-ChildItem 'C:\ProgramData\Krisp\Drivers\audio\x64' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' ' + $_.Length }
'--- ktapi service ---'
$s = Get-Service ktapi -ErrorAction SilentlyContinue
if ($s) { 'service=' + $s.Status } else { 'service=ABSENT' }
$pr = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\ktapi' -ErrorAction SilentlyContinue
if ($pr) { 'ImagePath=' + $pr.ImagePath }
'--- ktapi driver ---'
$d = Get-CimInstance Win32_SystemDriver -Filter "Name='ktapi'" -ErrorAction SilentlyContinue
if ($d) { 'driver state=' + $d.State } else { 'driver=ABSENT' }
'--- System32 ---'
if (Test-Path 'C:\Windows\System32\drivers\ktapi.sys') { 'present size=' + (Get-Item 'C:\Windows\System32\drivers\ktapi.sys').Length } else { 'absent' }
schtasks /delete /tn k2 /f 2>&1 | Out-Null