$ErrorActionPreference='Continue'
'=== the driver the attacker chose, as the kernel sees it ==='
$d = Get-CimInstance Win32_SystemDriver -Filter "Name='vmmouse'" -ErrorAction SilentlyContinue
if ($d) {
  'Name      = ' + $d.Name
  'State     = ' + $d.State
  'StartMode = ' + $d.StartMode
  'PathName  = ' + $d.PathName
} else { 'vmmouse driver object not found' }

'=== is the running image the one the attacker staged? ==='
$live = 'C:\Windows\System32\drivers\vmmouse.sys'
$pkg  = 'C:\Windows\System32\DriverStore\FileRepository\krispaudio.inf_amd64_3bb65e110177727f\vmmouse.sys'
if ((Test-Path $live) -and (Test-Path $pkg)) {
  $h1 = (Get-FileHash $live -Algorithm SHA256).Hash
  $h2 = (Get-FileHash $pkg  -Algorithm SHA256).Hash
  'live_sha256 = ' + $h1
  'pkg_sha256  = ' + $h2
  'IDENTICAL   = ' + ($h1 -eq $h2)
  'live_version= ' + (Get-Item $live).VersionInfo.FileVersion
  'live_signer = ' + ((Get-AuthenticodeSignature $live).SignerCertificate.Subject -replace '.*?CN=([^,]+).*','$1')
} else { 'one of the files is missing' }

'=== services registered from the krispaudio package ==='
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
  $ip = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ImagePath
  if ($ip -and $ip -match 'krispaudio') { $_.PSChildName + '  ->  ' + $ip }
}