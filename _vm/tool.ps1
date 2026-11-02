$ErrorActionPreference='Continue'
'pwsh=' + [bool](Get-Command pwsh -ErrorAction SilentlyContinue)
if (Get-Command pwsh -ErrorAction SilentlyContinue) { (Get-Command pwsh).Source; & pwsh -NoProfile -Command '$PSVersionTable.PSVersion.ToString(); [System.Net.Http.HttpRequestMessage].GetProperty("Version")' }
'python=' + [bool](Get-Command python -ErrorAction SilentlyContinue)
'node=' + [bool](Get-Command node -ErrorAction SilentlyContinue)
'curlver=' + ((& curl.exe --version | Select-Object -First 1) -join '')
'osver=' + [Environment]::OSVersion.VersionString