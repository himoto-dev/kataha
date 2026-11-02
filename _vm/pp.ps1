$ErrorActionPreference='Continue'
netsh interface portproxy delete v4tov4 listenport=15070 listenaddress=0.0.0.0 2>&1 | Out-Null
netsh interface portproxy add v4tov4 listenport=15070 listenaddress=0.0.0.0 connectport=50159 connectaddress=127.0.0.1 2>&1 | Out-String
netsh interface portproxy show all 2>&1 | Out-String
Start-Sleep -Seconds 2
'fw:' + ((New-NetFirewallRule -Name 'KrispLab-15070' -DisplayName 'lab15070' -Direction Inbound -Protocol TCP -Action Allow -LocalPort 15070 -ErrorAction SilentlyContinue) -ne $null)
Get-NetTCPConnection -State Listen -LocalPort 15070 -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort | Format-Table -AutoSize | Out-String