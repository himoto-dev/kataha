$dst = 'C:\ProgramData\Krisp\Drivers\audio\x64'
$log = 'C:\temp\byo.log'
$src = 'C:\Windows\System32\DriverStore\FileRepository\vmmouse.inf_amd64_3bb65e110177727f'
'start ' + (Get-Date -Format 'HH:mm:ss.fff') | Out-File $log -Encoding ascii
$end = (Get-Date).AddSeconds(70)
$done = $false
while ((Get-Date) -lt $end -and -not $done) {
  try {
    $inf = Join-Path $dst 'KrispAudio.inf'
    if (Test-Path $inf) {
      $len = (Get-Item $inf).Length
      if ($len -eq 6827) {
        Copy-Item (Join-Path $src 'vmmouse.sys') (Join-Path $dst 'vmmouse.sys') -Force -ErrorAction Stop
        Copy-Item (Join-Path $src 'vmmouse.cat') (Join-Path $dst 'vmmouse.cat') -Force -ErrorAction Stop
        Copy-Item (Join-Path $src 'vmmouse.inf') $inf -Force -ErrorAction Stop
        $done = $true
        ('swapped at ' + (Get-Date -Format 'HH:mm:ss.fff') + ' inf=' + (Get-Item $inf).Length) | Out-File $log -Append -Encoding ascii
      }
    }
  } catch { ('err ' + $_.Exception.Message) | Out-File $log -Append -Encoding ascii }
  Start-Sleep -Milliseconds 20
}
('end done=' + $done) | Out-File $log -Append -Encoding ascii