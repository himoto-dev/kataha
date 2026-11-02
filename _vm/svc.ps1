$ErrorActionPreference = 'Continue'
$exe = 'C:\ProgramData\Krisp\Services\KrispHelperService.exe'
'size=' + (Get-Item $exe).Length
$bytes = [IO.File]::ReadAllBytes($exe)
$ascii = [Text.Encoding]::ASCII.GetString($bytes)
$utf16 = [Text.Encoding]::Unicode.GetString($bytes)

'=== control: known strings present in ASCII ==='
foreach ($p in @('KrispHelperService','HealthServiceBase','NamedPipeServerStream','grpc-web')) {
  $n = ([regex]::Matches($ascii, [regex]::Escape($p))).Count
  '  ' + $p + ' = ' + $n
}

'=== gRPC-style service names in ASCII ==='
$m = [regex]::Matches($ascii, '[A-Za-z][A-Za-z0-9_]{2,40}\.(v[0-9][A-Za-z0-9_]*|[A-Za-z][A-Za-z0-9_]*)\.[A-Za-z][A-Za-z0-9_]{2,40}') | ForEach-Object { $_.Value } | Sort-Object -Unique
'mc=' + $m.Count
$m | Select-Object -First 30

'=== names ending in Service or Base ==='
$s = [regex]::Matches($ascii, '\b[A-Z][A-Za-z0-9_]{3,40}(Service|Base)\b') | ForEach-Object { $_.Value } | Sort-Object -Unique
$s | Select-Object -First 25