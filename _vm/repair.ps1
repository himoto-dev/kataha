$ErrorActionPreference = 'Continue'
'=== state before repair (tampered) ==='
foreach ($f in @('KrispAudio.sys','KrispAudio.inf')) {
  $p = 'C:\ProgramData\Krisp\Drivers\audio\x64\' + $f
  if (Test-Path $p) { $i = Get-Item $p; 'BEFORE ' + $f + ' size=' + $i.Length + ' sha256=' + (Get-FileHash $p -Algorithm SHA256).Hash.Substring(0,16) }
}

'=== repair ==='
$log = 'C:\temp\repair.log'
Remove-Item $log -ErrorAction SilentlyContinue
$sw = [Diagnostics.Stopwatch]::StartNew()
$p = Start-Process msiexec.exe -ArgumentList '/fva','C:\temp\KrispDriverInstaller.msi','/qn','/l*v',$log -Wait -PassThru
$sw.Stop()
'repair_exit=' + $p.ExitCode + ' elapsed_ms=' + $sw.ElapsedMilliseconds
Start-Sleep -Seconds 2

'=== state after repair ==='
foreach ($f in @('KrispAudio.sys','KrispAudio.inf')) {
  $q = 'C:\ProgramData\Krisp\Drivers\audio\x64\' + $f
  if (Test-Path $q) { $j = Get-Item $q; 'AFTER ' + $f + ' size=' + $j.Length + ' sha256=' + (Get-FileHash $q -Algorithm SHA256).Hash.Substring(0,16) }
}

'=== log evidence: DriverInstallRun / InstallerHelper ==='
if (Test-Path $log) {
  Select-String -Path $log -Pattern 'DriverInstallRun|InstallerHelper|audioInf|DriverInstallArgs' -ErrorAction SilentlyContinue | Select-Object -First 12 | ForEach-Object { $_.Line.Trim().Substring(0, [Math]::Min(180, $_.Line.Trim().Length)) }
}