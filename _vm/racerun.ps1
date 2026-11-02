$ErrorActionPreference='Continue'
$pw='Lab!Test#2026'
$N = 8
$out = 'C:\temp\race_results.txt'
Remove-Item $out -ErrorAction SilentlyContinue
'iter,swapped,install_exit,final_inf_size,outcome' | Out-File $out -Encoding ascii
for ($i=1; $i -le $N; $i++) {
  Start-Process msiexec.exe -ArgumentList '/x','C:\temp\KrispDriverInstaller.msi','/qn' -Wait | Out-Null
  Remove-Item 'C:\ProgramData\Krisp' -Recurse -Force -ErrorAction SilentlyContinue
  schtasks /delete /tn lab_pre /f 2>&1 | Out-Null
  schtasks /create /tn lab_pre /tr 'C:\temp\pre.bat' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
  schtasks /run /tn lab_pre 2>&1 | Out-Null
  Start-Sleep -Seconds 5
  schtasks /delete /tn lab_pre /f 2>&1 | Out-Null
  schtasks /delete /tn lab_rw /f 2>&1 | Out-Null
  schtasks /create /tn lab_rw /tr 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\temp\racewatch.ps1' /sc once /st 23:59 /ru tester /rp $pw /rl LIMITED /f 2>&1 | Out-Null
  schtasks /run /tn lab_rw 2>&1 | Out-Null
  Start-Sleep -Seconds 2
  $p = Start-Process msiexec.exe -ArgumentList '/i','C:\temp\KrispDriverInstaller.msi','/qn' -Wait -PassThru
  $exit = $p.ExitCode
  Start-Sleep -Seconds 2
  $inf = 'C:\ProgramData\Krisp\Drivers\audio\x64\KrispAudio.inf'
  $sz = -1
  if (Test-Path $inf) { $sz = (Get-Item $inf).Length }
  $sw = 'unknown'
  if ($sz -eq 1931) { $sw = 'YES' } elseif ($sz -eq 6827) { $sw = 'no' }
  $outcome = 'other'
  if ($exit -eq 0 -and $sw -eq 'YES') { $outcome = 'SUCCESS' }
  elseif ($exit -ne 0) { $outcome = 'FAILED_EXIT' }
  elseif ($sw -eq 'no') { $outcome = 'NO_RACE' }
  ('' + $i + ',' + $sw + ',' + $exit + ',' + $sz + ',' + $outcome) | Out-File $out -Append -Encoding ascii
  schtasks /delete /tn lab_rw /f 2>&1 | Out-Null
}
'DONE' | Out-File $out -Append -Encoding ascii