$stream = [System.IO.File]::OpenRead('C:\Program Files (x86)\HTTPDebuggerPro\drv2\x64\netfilter2.sys')
$buf = New-Object byte[] 64
$stream.Read($buf, 0, 64) | Out-Null
$stream.Close()
$hex = ''
foreach ($x in $buf) { $hex += $x.ToString('X2') + ' ' }
Write-Output $hex
$hex = ''
foreach ($x in $b) { $hex += $x.ToString('X2') + ' ' }
Write-Output $hex
