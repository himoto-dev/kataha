$ErrorActionPreference = 'Continue'
'krisp_exists=' + (Test-Path C:\ProgramData\Krisp)
'tester_enabled=' + (Get-LocalUser -Name tester -ErrorAction SilentlyContinue).Enabled
'tester_output:'
Get-Content 'C:\temp\tester.out' -ErrorAction SilentlyContinue
'batch_right:'
secedit /export /cfg C:\temp\sec_chk.inf /quiet 2>&1 | Out-Null
Get-Content 'C:\temp\sec_chk.inf' -ErrorAction SilentlyContinue | Select-String 'SeBatchLogonRight'
'last_boot=' + (Get-CimInstance Win32_OperatingSystem).LastBootUpTime