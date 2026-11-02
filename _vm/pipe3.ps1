$ErrorActionPreference = 'Continue'
'=== all named pipes ==='
$pipes = [System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { $_.Replace('\\.\pipe\','') } | Sort-Object
'count=' + $pipes.Count
$pipes

'=== listening TCP of the helper pid ==='
$proc = Get-Process -Id 2848 -ErrorAction SilentlyContinue
if ($proc) {
  $conns = Get-NetTCPConnection -OwningProcess 2848 -ErrorAction SilentlyContinue
  if ($conns) { $conns | Select-Object LocalAddress, LocalPort, State | Format-Table -AutoSize | Out-String } else { 'no TCP' }
}