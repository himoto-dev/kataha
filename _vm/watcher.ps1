$dst = 'C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.sys'
$log = 'C:\temp\watch.log'
'start ' + (Get-Date -Format 'HH:mm:ss.fff') | Out-File $log -Encoding ascii
$end = (Get-Date).AddSeconds(70)
$hits = 0
while ((Get-Date) -lt $end) {
    try {
        if (Test-Path $dst) {
            $i = Get-Item $dst -ErrorAction Stop
            if ($i.Length -eq 81080) {
                [IO.File]::WriteAllText($dst, 'RACE_WON_BY_STANDARD_USER')
                $hits++
                ('replace #' + $hits + ' at ' + (Get-Date -Format 'HH:mm:ss.fff')) | Out-File $log -Append -Encoding ascii
            }
        }
    } catch { ('err ' + $_.Exception.Message) | Out-File $log -Append -Encoding ascii }
    Start-Sleep -Milliseconds 25
}
('end hits=' + $hits) | Out-File $log -Append -Encoding ascii