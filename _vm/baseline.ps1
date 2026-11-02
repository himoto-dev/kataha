$ErrorActionPreference = 'Continue'
'=== identity ==='
whoami
'admin=' + ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
(Get-CimInstance Win32_OperatingSystem).Caption
'=== ProgramData\Krisp baseline ==='
'exists=' + (Test-Path C:\ProgramData\Krisp)
if (Test-Path C:\ProgramData\Krisp) { (Get-Acl C:\ProgramData\Krisp).Sddl }
'=== local users ==='
Get-LocalUser | Select-Object Name, Enabled, Description | Format-Table -AutoSize | Out-String
'=== ProgramData ACL (parent) ==='
(Get-Acl C:\ProgramData).Sddl