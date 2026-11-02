$ErrorActionPreference = 'Continue'
$d = 'C:\ProgramData\Krisp'
'=== ACL of pre-created directory ==='
$a = Get-Acl $d
'Owner=' + $a.Owner
'AccessToString:'
$a.AccessToString
'AreAccessRulesProtected=' + $a.AreAccessRulesProtected
'=== ACE detail ==='
foreach ($e in $a.Access) { 'ACE ' + $e.IdentityReference + ' :: ' + $e.FileSystemRights + ' :: ' + $e.InheritanceFlags }