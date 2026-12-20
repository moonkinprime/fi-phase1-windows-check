# Диагностика VM перед редакцией 7.3, часть 2 (НЕ часть инструкции). Ничего не устанавливает.
# C: команды инструкции при политике выполнения Restricted/AllSigned (Windows 11 по умолчанию Restricted).
# D: advproxy для пользователя на чистой машине; что показывает netsh show advproxy, когда настройки не читаются.
param([string]$Out = 'C:\diag73', [string]$Payload = '')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $Out | Out-Null
$f = "$Out\diag73b_$([Environment]::UserName).txt"
$U8 = New-Object System.Text.UTF8Encoding $false
function W($m) { Write-Host $m; [IO.File]::AppendAllText($f, "$m`r`n", $U8) }
$adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
W "user $(whoami) admin $adm PS $($PSVersionTable.PSVersion)"
W "Get-ExecutionPolicy -List: $((Get-ExecutionPolicy -List | ForEach-Object { "$($_.Scope)=$($_.ExecutionPolicy)" }) -join ', ')"
$probe = @'
$r = @()
$tmp = [IO.Path]::GetTempFileName()
foreach ($t in @(
  { Get-FileHash -Algorithm SHA256 -LiteralPath $tmp | Out-Null },
  { Get-AuthenticodeSignature -LiteralPath "$env:SystemRoot\System32\netsh.exe" | Out-Null },
  { Invoke-WebRequest -Uri 'https://pypi.org/simple/pip/' -UseBasicParsing -Method Head -TimeoutSec 20 | Out-Null },
  { Get-AppxPackage -Name 'PythonSoftwareFoundation.Python.3.14*' | Out-Null },
  { Get-Item -LiteralPath $tmp | Out-Null }, { Get-ItemProperty -LiteralPath 'HKCU:\Software' | Out-Null },
  { Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/c','exit 0' -Wait -WindowStyle Hidden },
  { Get-Date -Format s | Out-Null }, { Split-Path $tmp | Out-Null }, { Join-Path 'C:\' 'x' | Out-Null }, { Resolve-Path C:\ | Out-Null },
  { Set-Content -LiteralPath $tmp -Value 'x' }, { Get-Content -LiteralPath $tmp | Out-Null }, { Remove-Item -LiteralPath $tmp },
  { Add-Type -TypeDefinition 'public static class ProbeT73 { public static int X() { return 1; } }'; if ([ProbeT73]::X() -ne 1) { throw 'bad' } }
)) { try { & $t; $r += "OK   $($t.ToString().Trim().Split(' ')[0])" } catch { $r += "FAIL $($t.ToString().Trim().Split(' ')[0]): $($_.Exception.Message)" } }
$r += "policy in process: $(Get-ExecutionPolicy)"
$r -join "`n"
'@
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
foreach ($pol in 'Restricted', 'AllSigned', 'RemoteSigned', '') {
  $a = @('-NoProfile'); if ($pol) { $a += '-ExecutionPolicy', $pol }; $a += '-EncodedCommand', $enc
  $o = & "$PSHOME\powershell.exe" @a 2>&1 | ForEach-Object { "$_" }
  W "== C политика '$pol' (как окно, куда вставляют команды):"; foreach ($l in $o) { W "    $l" }
}
# D: advproxy
function Show { W "    show advproxy: $((& "$env:SystemRoot\System32\netsh.exe" winhttp show advproxy 2>&1) -join ' ' -replace '\s+', ' ') (exit $LASTEXITCODE)" }
if ($Payload -and (Test-Path "$Payload\INSTALL_CHECK.md")) {
  $md = Get-Content -Raw -Encoding UTF8 "$Payload\INSTALL_CHECK.md"; $b0 = [regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```')[0].Groups[1].Value
  function Cut([string]$t, [string]$a, [string]$b) { $i = $t.IndexOf($a); $j = $t.IndexOf($b, $i + 1); $t.Substring($i, $j - $i) }
  Invoke-Expression (Cut $b0 '  function global:RegSubKeysStrict(' '  function global:PathStrict')
  Invoke-Expression (Cut $b0 '  function global:Assert-NetEnv {' '  function global:Assert-Signed(')
  function global:Need($c, $m) { if (-not $c) { throw "СТОП: $m" } }
  function global:Log { process { } }
}
function NetEnv72 { try { Assert-NetEnv; W '    7.2 Assert-NetEnv: OK' } catch { W "    7.2 Assert-NetEnv: $($_.Exception.Message.Substring(0, [Math]::Min(300, $_.Exception.Message.Length)))" } }
$IS = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
function Bin([string]$hive, [string]$sub) { $k = if ($hive -eq 'HKLM') { [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub) } else { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($sub) }
  if (-not $k) { return "$hive\$sub нет" }; $s = @(); foreach ($n in $k.GetValueNames()) { $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames'); if ($v -is [byte[]]) { $v = ($v | ForEach-Object { $_.ToString('x2') }) -join '' }; $s += "[$n]=$v" }; $k.Close(); "$hive\$sub " + ($s -join ' ') }
W '== D0 исходно'; Show; NetEnv72; W "    $(Bin HKCU $IS)"; W "    $(Bin HKCU "$IS\Connections")"
foreach ($c in @(@('manual', '{"Proxy":"127.0.0.1:9","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":false}'),
                 @('pac', '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"http://127.0.0.1:9/p.pac","AutoDetect":false}'),
                 @('autodetect', '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":true}'),
                 @('direct', '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":false}'))) {
  $o = (& "$env:SystemRoot\System32\netsh.exe" winhttp set advproxy setting-scope=user "settings=$($c[1])" 2>&1) -join ' ' -replace '\s+', ' '
  W "== D user $($c[0]): exit $LASTEXITCODE $o"; Show; NetEnv72; W "    $(Bin HKCU $IS)"; W "    $(Bin HKCU "$IS\Connections")"
}
# netsh show advproxy, когда ветка пользователя не читается
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
foreach ($sub in "$IS\Connections", $IS) {
  $acl = Get-Acl "HKCU:\$sub"; $rule = New-Object System.Security.AccessControl.RegistryAccessRule($me, 'ReadKey', 'None', 'None', 'Deny'); $acl.AddAccessRule($rule)
  try { Set-Acl "HKCU:\$sub" $acl; W "== D deny read HKCU\$sub"; Show; NetEnv72 } catch { W "  deny failed: $($_.Exception.Message)" }
  $acl = Get-Acl "HKCU:\$sub"; [void]$acl.RemoveAccessRule($rule); Set-Acl "HKCU:\$sub" $acl
}
if ($adm) {
  foreach ($sub in "SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections") {
    $acl = Get-Acl "HKLM:\$sub"; $rule = New-Object System.Security.AccessControl.RegistryAccessRule($me, 'ReadKey', 'None', 'None', 'Deny'); $acl.AddAccessRule($rule)
    try { Set-Acl "HKLM:\$sub" $acl; W "== D deny read HKLM\$sub (admin)"; Show; NetEnv72 } catch { W "  deny failed: $($_.Exception.Message)" }
    $acl = Get-Acl "HKLM:\$sub"; [void]$acl.RemoveAccessRule($rule); Set-Acl "HKLM:\$sub" $acl
  }
  # политика ProxySettingsPerUser=0 + прокси машины, затем пользователь пытается свой direct
  $o = (& "$env:SystemRoot\System32\netsh.exe" winhttp set advproxy setting-scope=machine 'settings={"Proxy":"127.0.0.1:9","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":false}' 2>&1) -join ' ' -replace '\s+', ' '
  W "== D machine manual: $o"; Show; NetEnv72; W "    $(Bin HKLM 'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings')"
  $o = (& "$env:SystemRoot\System32\netsh.exe" winhttp set advproxy setting-scope=machine 'settings={"Proxy":"","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":false}' 2>&1) -join ' ' -replace '\s+', ' '
  W "== D machine direct: $o"; Show; NetEnv72
  W "    policy after: $(Bin HKLM 'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings')"
}
W 'done'
