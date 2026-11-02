$ErrorActionPreference = 'Continue'
$pwPlain = 'Lab!Test#2026'
Remove-Item 'C:\temp\net.out' -ErrorAction SilentlyContinue
'=== control: connect as administrator ==='
$ok = Test-NetConnection -ComputerName 127.0.0.1 -Port 50159 -InformationLevel Quiet -WarningAction SilentlyContinue
'admin_connect=' + $ok
'=== HTTP probe as administrator ==='
try { $r = Invoke-WebRequest -Uri 'http://127.0.0.1:50159/' -UseBasicParsing -TimeoutSec 6 -ErrorAction Stop; 'status=' + $r.StatusCode; 'len=' + $r.RawContentLength; $r.Content.Substring(0,[Math]::Min(200,$r.Content.Length)) } catch { 'http_err=' + $_.Exception.Message.Substring(0,[Math]::Min(180,$_.Exception.Message.Length)) }

'=== as tester ==='
schtasks /delete /tn lab_net /f 2>&1 | Out-Null
schtasks /create /tn lab_net /tr 'C:\temp\net.bat' /sc once /st 23:59 /ru tester /rp $pwPlain /rl LIMITED /f 2>&1 | Out-Null
schtasks /run /tn lab_net 2>&1 | Out-Null
Start-Sleep -Seconds 10
Get-Content 'C:\temp\net.out' -ErrorAction SilentlyContinue
schtasks /delete /tn lab_net /f 2>&1 | Out-Null