$ErrorActionPreference='Continue'
$root='C:\Windows\System32\DriverStore\FileRepository'
$cands = Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | ForEach-Object {
  $d=$_.FullName
  $inf = Get-ChildItem $d -Filter *.inf -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($inf) {
    $cat = Get-ChildItem $d -Filter *.cat -ErrorAction SilentlyContinue | Select-Object -First 1
    $sys = Get-ChildItem $d -Filter *.sys -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cat -and $sys -and $sys.Length -lt 200000 -and $sys.Length -gt 5000) {
      [pscustomobject]@{ Dir=$_.Name; Inf=$inf.Name; Cat=$cat.Name; Sys=$sys.Name; SysSize=$sys.Length; Ver=$sys.VersionInfo.FileVersion }
    }
  }
}
'candidates=' + $cands.Count
$cands | Select-Object -First 8 | Format-Table -AutoSize | Out-String
$pick = $cands | Where-Object { $_.Ver } | Select-Object -First 1
if (-not $pick) { $pick = $cands | Select-Object -First 1 }
'PICK_DIR=' + $pick.Dir
'PICK_INF=' + $pick.Inf
'PICK_CAT=' + $pick.Cat
'PICK_SYS=' + $pick.Sys
'PICK_VER=' + $pick.Ver