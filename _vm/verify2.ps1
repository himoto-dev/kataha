$ErrorActionPreference='Continue'
$pw='Lab!Test#2026'
$R='C:\temp\verify.txt'
function Say($t) { $t | Tee-Object -FilePath $R -Append }

Say '=== PHASE 4: control - without the pre-created ACE a standard user cannot replace the driver ==='
Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
$p4 = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn' -Wait -PassThru
Start-Sleep -Seconds 2
$sys='C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.sys'
Say ('P4.1 install_without_ace_exit = ' + $p4.ExitCode)
$before = (Get-Item $sys).Length
Remove-Item 'C:\temp\cap2.out' -ErrorAction SilentlyContinue
schtasks /delete /tn v4 /f 2>&1 | Out-Null
schtasks /create /tn v4 /tr 'C:\temp\cap.bat' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn v4 2>&1 | Out-Null
Start-Sleep -Seconds 8
schtasks /delete /tn v4 /f 2>&1 | Out-Null
$after = (Get-Item $sys).Length
Say ('P4.2 sys_size_before = ' + $before + '  after = ' + $after + '  unchanged = ' + ($before -eq $after))
Get-Content 'C:\temp\cap.out' -ErrorAction SilentlyContinue | ForEach-Object { Say ('P4.3 ' + $_) }

Say '=== PHASE 5: sink - BYOVD substitution, install succeeds, kernel runs the attacker image ==='
Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
schtasks /delete /tn v5 /f 2>&1 | Out-Null
schtasks /create /tn v5 /tr 'C:\temp\pre.bat' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn v5 2>&1 | Out-Null
Start-Sleep -Seconds 6
schtasks /delete /tn v5 /f 2>&1 | Out-Null
schtasks /delete /tn v5w /f 2>&1 | Out-Null
schtasks /create /tn v5w /tr 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\temp\racewatch.ps1' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn v5w 2>&1 | Out-Null
Start-Sleep -Seconds 2
$log='C:\temp\v5.log'
Remove-Item $log -ErrorAction SilentlyContinue
$p5 = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn','/l*v',$log -Wait -PassThru
Start-Sleep -Seconds 3
Say ('P5.1 install_exit = ' + $p5.ExitCode)
$inf='C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.inf'
Say ('P5.2 staged_inf_size = ' + (Get-Item $inf -ErrorAction SilentlyContinue).Length + '  (1931 = attacker INF)')
$pkg='C:\Windows\System32\DriverStore\FileRepository\krispaudio.inf_amd64_3bb65e110177727f\vmmouse.sys'
Say ('P5.3 attacker_driver_in_krispaudio_pkg = ' + (Test-Path $pkg))
$live='C:\Windows\System32\drivers\vmmouse.sys'
if ((Test-Path $live) -and (Test-Path $pkg)) {
  $h1=(Get-FileHash $live -Algorithm SHA256).Hash; $h2=(Get-FileHash $pkg -Algorithm SHA256).Hash
  Say ('P5.4 live_sha256 = ' + $h1)
  Say ('P5.5 pkg_sha256  = ' + $h2)
  Say ('P5.6 IDENTICAL   = ' + ($h1 -eq $h2))
}
$d5 = Get-CimInstance Win32_SystemDriver -Filter "Name='vmmouse'" -ErrorAction SilentlyContinue
Say ('P5.7 driver_state = ' + $d5.State + '  path = ' + $d5.PathName)
Say 'DONE'