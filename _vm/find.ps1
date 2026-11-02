$ErrorActionPreference = 'Continue'
# find signed drivers already on the system with a version higher than 5.3.2.1
$cands = Get-ChildItem 'C:\Windows\System32\drivers' -Filter *.sys -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 20000 } | ForEach-Object {
  $v = $_.VersionInfo.FileVersion
  if ($v) { [pscustomobject]@{ Name=$_.Name; Path=$_.FullName; Size=$_.Length; Ver=$v } }
} | Where-Object { $_.Ver -match '^\d+' -and ([version](($_.Ver -split ' ')[0])) -gt [version]'5.3.2.1' } | Sort-Object { [version](($_.Ver -split ' ')[0]) } -Descending
'=== candidates with version > 5.3.2.1 ==='
$cands | Select-Object -First 6 Name, Size, Ver | Format-Table -AutoSize | Out-String
$pick = $cands | Select-Object -First 1
'picked=' + $pick.Path + ' ver=' + $pick.Ver + ' size=' + $pick.Size
$pick.Path | Set-Content 'C:\temp\pick.txt'