$ErrorActionPreference='Continue'
'=== CONTROL: can a standard user create a kernel service? ==='
$pw='Lab!Test#2026'
$bat = 'C:\temp\scctrl.bat'
@('@echo off','sc create ktatest type= kernel start= demand binPath= C:\Windows\System32\drivers\ktapi.sys > C:\temp\scctrl.out 2>&1','echo RC=%ERRORLEVEL% >> C:\temp\scctrl.out','sc delete ktatest >> C:\temp\scctrl.out 2>&1') | Set-Content $bat -Encoding ascii
Remove-Item 'C:\temp\scctrl.out' -ErrorAction SilentlyContinue
schtasks /delete /tn ctl /f 2>&1 | Out-Null
schtasks /create /tn ctl /tr $bat /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn ctl 2>&1 | Out-Null
Start-Sleep -Seconds 8
schtasks /delete /tn ctl /f 2>&1 | Out-Null
Get-Content 'C:\temp\scctrl.out' -ErrorAction SilentlyContinue
'=== ktapi.sys currently on the VM? ==='
'in_drivers=' + (Test-Path 'C:\Windows\System32\drivers\ktapi.sys')