$ErrorActionPreference = 'Stop'
$url = 'http://192.168.182.151:8080/KrispDriverInstaller_msi_c7dd15b0c015'
$dst = 'C:\temp\KrispDriverInstaller.msi'
$ProgressPreference = 'SilentlyContinue'
if (Test-Path $dst) { Remove-Item $dst -Force }
$sw = [Diagnostics.Stopwatch]::StartNew()
Invoke-WebRequest -Uri $url -OutFile $dst -UseBasicParsing
$sw.Stop()
'elapsed_ms=' + $sw.ElapsedMilliseconds
$f = Get-Item $dst
'size=' + $f.Length
'sha256=' + (Get-FileHash $dst -Algorithm SHA256).Hash

'--- expected from the lab ---'