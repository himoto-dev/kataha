$ErrorActionPreference='Continue'
Add-Type -AssemblyName System.Net.Http
$frame = [byte[]](0,0,0,0,0)
function Call-Rpc($path) {
  $h = New-Object System.Net.Http.HttpClientHandler
  $h.ServerCertificateCustomValidationCallback = { $true }
  $c = New-Object System.Net.Http.HttpClient($h)
  $c.Timeout = [TimeSpan]::FromSeconds(8)
  $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, ('http://127.0.0.1:50159' + $path))
  $req.Version = [Version]::new(2,0)
  $req.VersionPolicy = [System.Net.Http.HttpVersionPolicy]::RequestVersionExact
  $bc = New-Object System.Net.Http.ByteArrayContent($frame)
  $bc.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/grpc')
  $req.Content = $bc
  try {
    $resp = $c.SendAsync($req).GetAwaiter().GetResult()
    $bytes = $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
    $hex = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
    'HTTPVER=' + $resp.Version + ' STATUS=' + [int]$resp.StatusCode + ' LEN=' + $bytes.Length
    'BODY=' + $hex
  } catch { 'ERR=' + $_.Exception.Message }
}
'=== HealthService/Check ==='
Call-Rpc '/Krisp.AppService.HealthService/Check'
'=== InstallService/Execute ==='
Call-Rpc '/Krisp.AppService.InstallService/Execute'