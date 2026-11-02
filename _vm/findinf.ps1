$ErrorActionPreference='SilentlyContinue'
$p = 'E:\int2Dh\phantom'
$ic = Get-ChildItem $p -Recurse -File | Where-Object { $_.Extension -eq '.inf' -or $_.Extension -eq '.cat' }
'inf_cat_count=' + @($ic).Count
$ic | Select-Object -First 10 -ExpandProperty FullName
'--- files mentioning ktapi ---'
$refs = Get-ChildItem $p -Recurse -File | Where-Object { $_.Length -lt 2000000 -and @('.c','.h','.md','.txt','.bat','.json','.py','.ps1') -contains $_.Extension } | Select-String -Pattern 'ktapi' -List
$refs | Select-Object -First 12 -ExpandProperty Path