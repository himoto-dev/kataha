$ErrorActionPreference = 'Continue'
'=== service ==='
$s = Get-Service -Name 'KrispHelperService' -ErrorAction SilentlyContinue
if ($s) { 'status=' + $s.Status + ' startType=' + $s.StartType } else { 'service=ABSENT' }

'=== binary ==='
'exe_exists=' + (Test-Path 'C:\ProgramData\Krisp\Services\KrispHelperService.exe')

'=== named pipes matching krisp/helper ==='
$pipes = [System.IO.Directory]::GetFiles('\\.\pipe\')
'total_pipes=' + $pipes.Count
$pipes | Where-Object { $_ -match 'krisp|helper' } | ForEach-Object { 'PIPE ' + $_ }

'=== processes ==='
Get-Process | Where-Object { $_.Name -match 'Krisp' } | Select-Object Id, Name, Path | Format-Table -AutoSize | Out-String