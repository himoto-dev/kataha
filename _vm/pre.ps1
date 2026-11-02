$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
'=== uninstall to get a clean state ==='
$p = Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait -PassThru
'uninstall_exit=' + $p.ExitCode
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
'clean=' + (-not (Test-Path C:\ProgramData\Krisp))

'=== pre-create as tester with an inheritable FullControl ACE ==='
Remove-Item 'C:\temp\pre.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_pre2 /f 2>&1 | Out-Null
schtasks /create /tn lab_pre2 /tr 'C:\temp\pre.bat' /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn lab_pre2 2>&1 | Out-Null
Start-Sleep -Seconds 8
Get-Content 'C:\temp\pre.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_pre2 /f 2>&1 | Out-Null