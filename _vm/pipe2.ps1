$ErrorActionPreference = 'Continue'
'=== clean ==='
Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
'clean=' + (-not (Test-Path C:\ProgramData\Krisp))

'=== clean install, no watcher ==='
$p = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn' -Wait -PassThru
'install_exit=' + $p.ExitCode
Start-Sleep -Seconds 3

'=== service ==='
$s = Get-Service -Name 'KrispHelperService' -ErrorAction SilentlyContinue
if ($s) { 'status=' + $s.Status + ' startType=' + $s.StartType } else { 'service=ABSENT' }
if ($s -and $s.Status -ne 'Running') { Start-Service 'KrispHelperService' -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3; 'after_start=' + (Get-Service 'KrispHelperService').Status }

'=== processes ==='
Get-Process | Where-Object { $_.Name -match 'Krisp' } | Select-Object Id, Name | Format-Table -AutoSize | Out-String

'=== pipes matching krisp/helper ==='
$pipes = [System.IO.Directory]::GetFiles('\\.\pipe\')
'total_pipes=' + $pipes.Count
$pipes | Where-Object { $_ -match 'krisp|helper' } | ForEach-Object { 'PIPE ' + $_ }