@echo off
set OUT=C:\temp\net.out
echo --- probe 127.0.0.1:50159 as %USERNAME% --- > %OUT%
powershell -NoProfile -Command "try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect('127.0.0.1',50159); 'TCP_CONNECT=OK' ; $s=$c.GetStream(); $b=[Text.Encoding]::ASCII.GetBytes(\"GET / HTTP/1.1`r`nHost: 127.0.0.1`r`nConnection: close`r`n`r`n\"); $s.Write($b,0,$b.Length); $s.Flush(); Start-Sleep -Milliseconds 800; $buf=New-Object byte[] 512; $n=$s.Read($buf,0,512); 'BYTES=' + $n; [Text.Encoding]::ASCII.GetString($buf,0,$n); $c.Close() } catch { 'ERR=' + $_.Exception.Message }" >> %OUT% 2>&1
type %OUT%