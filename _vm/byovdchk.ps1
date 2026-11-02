$ErrorActionPreference='Continue'
$known = @('dbutil_2_3.sys','RTCore64.sys','gdrv.sys','AsIO3.sys','AsUpIO.sys','cpuz141.sys','iqvw64e.sys','nvoclock.sys','WinRing0.sys','WinRing0x64.sys','speedfan.sys','msio64.sys','ene.sys','AsIO2.sys','GLD.sys')
'--- known BYOVD drivers present? ---'
$hit = $false
foreach ($n in $known) {
  $p = Join-Path 'C:\Windows\System32\drivers' $n
  if (Test-Path $p) { 'FOUND ' + $n; $hit = $true }
}
if (-not $hit) { 'none of the sampled BYOVD names are present' }
'--- vulnerable-driver blocklist policy ---'
$ci = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
if (Test-Path $ci) { (Get-ItemProperty $ci).VulnerableDriverBlocklistEnable } else { 'no CI Config key' }
'--- HVCI / memory integrity ---'
try { (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard).SecurityServicesRunning -join ',' } catch { 'n/a' }