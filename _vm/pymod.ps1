$ErrorActionPreference='Continue'
$py = (Get-Command python).Source
'python=' + $py
& $py -c "import sys; print(sys.version)"
foreach ($m in @('h2','httpx','hyper','grpc','google.protobuf','hpack')) {
  $r = & $py -c "import importlib,sys; m=importlib.util.find_spec('$m'); print('YES' if m else 'NO')" 2>&1
  '  ' + $m + ' = ' + ($r -join '')
}