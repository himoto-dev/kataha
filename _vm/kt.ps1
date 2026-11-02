$ErrorActionPreference='Continue'
sc.exe stop kta 2>&1 | Out-Null
sc.exe delete kta 2>&1 | Out-Null
Copy-Item 'C:\temp\ktapi.sys' 'C:\Windows\System32\drivers\ktapi.sys' -Force
'copy_ok=' + (Test-Path 'C:\Windows\System32\drivers\ktapi.sys')
'sig=' + (Get-AuthenticodeSignature 'C:\Windows\System32\drivers\ktapi.sys').Status
'--- create ---'
sc.exe create kta type= kernel start= demand binPath= C:\Windows\System32\drivers\ktapi.sys 2>&1 | Out-String
'--- start ---'
sc.exe start kta 2>&1 | Out-String
Start-Sleep -Seconds 2
'state=' + (Get-Service kta -ErrorAction SilentlyContinue).Status
'blocklist=' + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
'--- codeintegrity events (last 5) ---'
Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { $_.TimeCreated.ToString('HH:mm:ss') + ' ' + ($_.Message -replace "`r?`n",' ').Substring(0, [Math]::Min(180, ($_.Message -replace "`r?`n",' ').Length)) }
'--- cleanup ---'
sc.exe stop kta 2>&1 | Out-Null
sc.exe delete kta 2>&1 | Out-Null