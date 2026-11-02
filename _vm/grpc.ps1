$ErrorActionPreference = 'Continue'
'=== curl ==='
$cv = & curl.exe --version 2>&1 | Select-Object -First 1
$cv
$h2 = & curl.exe --version 2>&1 | Select-String 'HTTP2'
'http2_support=' + [bool]$h2

# gRPC frame: 1 byte compressed-flag + 4 byte big-endian length, then protobuf (empty message = 0 length)
$frame = [byte[]](0x00,0x00,0x00,0x00,0x00)
[IO.File]::WriteAllBytes('C:\temp\grpc.bin', $frame)
'frame_bytes=' + $frame.Length

'=== /grpc.health.v1.Health/Check ==='
& curl.exe --http2-prior-knowledge -s -i --max-time 8 -X POST -H 'content-type: application/grpc' -H 'te: trailers' --data-binary '@C:\temp\grpc.bin' 'http://127.0.0.1:50159/grpc.health.v1.Health/Check' 2>&1 | Out-String

'=== /grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo ==='
& curl.exe --http2-prior-knowledge -s -i --max-time 8 -X POST -H 'content-type: application/grpc' -H 'te: trailers' --data-binary '@C:\temp\grpc.bin' 'http://127.0.0.1:50159/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo' 2>&1 | Out-String