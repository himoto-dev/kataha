$ErrorActionPreference='Continue'
$pw='Lab!Test#2026'
$R='C:\temp\verify.txt'
Remove-Item $R -ErrorAction SilentlyContinue
function Say($t) { $t | Tee-Object -FilePath $R -Append }

Say '=== PHASE 0: clean state ==='
Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
Say ('P0.1 krisp_tree_absent = ' + (-not (Test-Path 'C:\ProgramData\Krisp')))
$adm = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*tester' }
Say ('P0.2 tester_not_admin = ' + ($null -eq $adm))
Say ('P0.3 tester_enabled = ' + (Get-LocalUser tester).Enabled)

Say '=== PHASE 1: entry - standard user creates the staging dir with an inheritable ACE ==='
schtasks /delete /tn v1 /f 2>&1 | Out-Null
schtasks /create /tn v1 /tr 'C:\temp\pre.bat' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn v1 2>&1 | Out-Null
Start-Sleep -Seconds 6
schtasks /delete /tn v1 /f 2>&1 | Out-Null
$d='C:\ProgramData\Krisp\Drivers\audio\x64'
Say ('P1.1 dir_created_by_tester = ' + (Test-Path $d))
$acl = (Get-Acl $d).AccessToString
Say ('P1.2 tester_has_inheritable_F = ' + [bool]($acl -match 'tester' -and $acl -match 'FullControl'))
Say ('P1.3 owner = ' + (Get-Acl $d).Owner)

Say '=== PHASE 2: control - unsigned INF is rejected ==='
Remove-Item 'C:\Windows\System32\krispprobe.txt' -Force -ErrorAction SilentlyContinue
schtasks /delete /tn v2 /f 2>&1 | Out-Null
schtasks /create /tn v2 /tr 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\temp\evilwatch.ps1' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn v2 2>&1 | Out-Null
Start-Sleep -Seconds 2
$p2 = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn' -Wait -PassThru
Start-Sleep -Seconds 2
Say ('P2.1 unsigned_install_exit = ' + $p2.ExitCode)
Say ('P2.2 nothing_written_to_System32 = ' + (-not (Test-Path 'C:\Windows\System32\krispprobe.txt')))
schtasks /delete /tn v2 /f 2>&1 | Out-Null

Say '=== PHASE 3: middle - SYSTEM-written driver inherits the attacker ACE ==='
Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
schtasks /delete /tn v3 /f 2>&1 | Out-Null
schtasks /create /tn v3 /tr 'C:\temp\pre.bat' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn v3 2>&1 | Out-Null
Start-Sleep -Seconds 6
schtasks /delete /tn v3 /f 2>&1 | Out-Null
$p3 = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn' -Wait -PassThru
Start-Sleep -Seconds 2
$sys='C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.sys'
Say ('P3.1 clean_install_exit = ' + $p3.ExitCode)
$sa = (Get-Acl $sys).AccessToString
Say ('P3.2 sys_owner = ' + (Get-Acl $sys).Owner)
Say ('P3.3 tester_FullControl_on_sys = ' + [bool]($sa -match 'tester' -and $sa -match 'FullControl'))
Say ('P3.4 sys_size = ' + (Get-Item $sys).Length)
Say 'DONE'