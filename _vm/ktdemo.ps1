$ErrorActionPreference='Continue'
$pw='Lab!Test#2026'
'=== clean ==='
sc.exe stop KrispAudioS 2>&1 | Out-Null
sc.exe delete KrispAudioS 2>&1 | Out-Null
Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
'clean=' + (-not (Test-Path 'C:\ProgramData\Krisp'))
schtasks /delete /tn k1 /f 2>&1 | Out-Null
schtasks /create /tn k1 /tr 'C:\temp\pre.bat' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn k1 2>&1 | Out-Null
Start-Sleep -Seconds 6
schtasks /delete /tn k1 /f 2>&1 | Out-Null
'precreated=' + (Test-Path 'C:\ProgramData\Krisp\Drivers\audio\x64')
schtasks /delete /tn k2 /f 2>&1 | Out-Null
schtasks /create /tn k2 /tr 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\temp\ktwatch.ps1' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn k2 2>&1 | Out-Null
Start-Sleep -Seconds 2
$log='C:\temp\kt.log'
Remove-Item $log -ErrorAction SilentlyContinue
$p = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn','/l*v',$log -Wait -PassThru
'install_exit=' + $p.ExitCode
Start-Sleep -Seconds 3
$sys='C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.sys'
if (Test-Path $sys) { 'staged_sys_size=' + (Get-Item $sys).Length + ' sha=' + (Get-FileHash $sys -Algorithm SHA256).Hash.Substring(0,16) } else { 'staged_sys=MISSING' }
'=== services pointing at KrispAudio ==='
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object { $ip=(Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ImagePath; if ($ip -and $ip -match 'KrispAudio') { $_.PSChildName + ' -> ' + $ip } }
'=== driver state ==='
foreach ($n in @('KrispAudioS','KrispAudio')) { $d = Get-CimInstance Win32_SystemDriver -Filter ("Name='" + $n + "'") -ErrorAction SilentlyContinue; if ($d) { $n + ' state=' + $d.State + ' path=' + $d.PathName } }
$f='C:\Windows\System32\drivers\KrispAudio.sys'
if (Test-Path $f) { 'drivers_sys_sha=' + (Get-FileHash $f -Algorithm SHA256).Hash.Substring(0,16) + ' size=' + (Get-Item $f).Length }
schtasks /delete /tn k2 /f 2>&1 | Out-Null