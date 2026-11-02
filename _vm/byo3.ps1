$ErrorActionPreference='Continue'
$log='C:\temp\byo_install.log'
'=== KMXCA InstallDrivers log ==='
if (Test-Path $log) { Select-String -Path $log -Pattern 'KMXCA|InstallDrivers|vmmouse|InfPath|inf=' -ErrorAction SilentlyContinue | Select-Object -First 25 | ForEach-Object { $t=$_.Line.Trim(); $t.Substring(0,[Math]::Min(190,$t.Length)) } }
'=== is vmmouse present in DriverStore? ==='
Get-ChildItem 'C:\Windows\System32\DriverStore\FileRepository' -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'vmmouse*' } | ForEach-Object { $_.Name }
'=== vmmouse service? ==='
$s = Get-Service -Name 'vmmouse' -ErrorAction SilentlyContinue
if ($s) { 'service=' + $s.Status + ' ' + $s.StartType } else { 'service=ABSENT' }
'=== setupapi tail ==='
$sa = 'C:\Windows\INF\setupapi.dev.log'
if (Test-Path $sa) { (Get-Content $sa -Tail 400 | Select-String -Pattern 'vmmouse|KrispAudio.inf' | Select-Object -Last 8 | ForEach-Object { $_.Line.Trim().Substring(0,[Math]::Min(150,$_.Line.Trim().Length)) }) }