# Диагностика VM перед редакцией 7.2 (НЕ часть инструкции): права Package Cache, прокси по умолчанию,
# поведение Test-Path/.NET при отказе в доступе. Ничего не устанавливает.
param([string]$Out = 'C:\diag72')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $Out | Out-Null
$f = "$Out\diag_$([Environment]::UserName).txt"
function W($m) { Write-Host $m; [IO.File]::AppendAllText($f, "$m`r`n", (New-Object System.Text.UTF8Encoding $false)) }
W "user $(whoami) admin $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) PS $($PSVersionTable.PSVersion) 64bit $([Environment]::Is64BitProcess)"
foreach ($pc in "$env:ProgramData\Package Cache", "$env:LOCALAPPDATA\Package Cache") {
  W "== $pc"
  try { $a = [IO.File]::GetAttributes($pc); W "  attrs $a" } catch { W "  attrs ERR $($_.Exception.GetType().FullName) / $($_.Exception.InnerException.GetType().FullName): $($_.Exception.Message)" }
  try { $d = [IO.Directory]::GetDirectories($pc); W "  dirs $($d.Count)"; $bad = 0
    foreach ($x in $d) { try { $null = [IO.Directory]::GetFiles($x) } catch { $bad++; if ($bad -le 5) { W "  sub ERR $x : $($_.Exception.InnerException.GetType().Name)" } } }
    W "  subdirs unreadable: $bad" } catch { W "  list ERR $($_.Exception.InnerException.GetType().FullName): $($_.Exception.Message)" }
  W "  Test-Path: $(Test-Path -LiteralPath $pc)"
}
if (Test-Path "$env:ProgramData\Package Cache") { W ((icacls "$env:ProgramData\Package Cache") -join ' | ') }
foreach ($p in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings',
  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') {
  W "== $p exists $(Test-Path $p)"
  foreach ($k in @(Get-Item $p -ErrorAction SilentlyContinue) + @(Get-ChildItem $p -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -eq 'Connections' })) {
    foreach ($n in $k.GetValueNames()) { $v = $k.GetValue($n); if ($v -is [byte[]]) { $v = 'BIN[' + $v.Length + '] ' + (($v | Select-Object -First 24 | ForEach-Object { $_.ToString('x2') }) -join ' ') }
      if ($k.PSChildName -eq 'Connections' -or $n -match 'Proxy|AutoConfig|AutoDetect|PerUser|Migrate') { W "  [$($k.PSChildName)] $n = $v" } }
  }
}
W "netsh winhttp: $((netsh winhttp show proxy) -join ' | ')"
foreach ($u in 'https://pypi.org/simple/', 'https://files.pythonhosted.org/', 'https://registry.npmjs.org/', 'https://www.python.org/ftp/python/') {
  $sp = [System.Net.WebRequest]::GetSystemWebProxy(); $dp = [System.Net.WebRequest]::DefaultWebProxy
  W "  $u system: $($sp.GetProxy([uri]$u)) bypassed $($sp.IsBypassed([uri]$u)); default: $(if ($dp) { "$($dp.GetType().FullName) $($dp.GetProxy([uri]$u)) bypassed $($dp.IsBypassed([uri]$u))" } else { 'null' })"
}
# поведение Test-Path и .NET при отказе в доступе (ключ/папка этого пользователя)
$rk = 'HKCU:\Software\diag72deny'; New-Item -Force "$rk\sub" | Out-Null
$acl = Get-Acl $rk; $rule = New-Object System.Security.AccessControl.RegistryAccessRule([Security.Principal.WindowsIdentity]::GetCurrent().Name, 'ReadKey', 'ContainerInherit', 'None', 'Deny')
$acl.AddAccessRule($rule); Set-Acl $rk $acl
W "registry deny: Test-Path $(Test-Path $rk); Test-Path sub $(Test-Path "$rk\sub")"
try { $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\diag72deny', $false); W "  OpenSubKey -> $k" } catch { W "  OpenSubKey ERR $($_.Exception.GetType().FullName) inner $($_.Exception.InnerException.GetType().FullName)" }
try { Get-ChildItem $rk -ErrorAction Stop | Out-Null; W '  GCI ok' } catch { W "  GCI ERR $($_.Exception.GetType().FullName)" }
try { try { $null = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\diag72deny', $false) } catch [System.Security.SecurityException] { W '  typed catch SecurityException: caught' } } catch { W "  typed catch: NOT caught $($_.Exception.GetType().FullName)" }
$acl = Get-Acl $rk; $acl.RemoveAccessRule($rule) | Out-Null; Set-Acl $rk $acl; Remove-Item -Recurse -Force $rk
$dd = "$env:LOCALAPPDATA\diag72deny"; New-Item -ItemType Directory -Force "$dd\inner" | Out-Null
icacls $dd /deny "$([Environment]::UserName):(RD)" | Out-Null
W "dir deny list: Test-Path $(Test-Path -LiteralPath $dd) inner $(Test-Path -LiteralPath "$dd\inner") Python314* via Get-Item: $(@(Get-Item -Path "$dd\x*" -ErrorAction SilentlyContinue).Count) err $($Error[0].Exception.GetType().Name)"
try { $null = [IO.Directory]::GetDirectories($dd); W '  GetDirectories ok' } catch { W "  GetDirectories ERR $($_.Exception.GetType().Name) inner $($_.Exception.InnerException.GetType().FullName)" }
try { W "  GetAttributes inner $([IO.File]::GetAttributes("$dd\inner")) missing:"; $null = [IO.File]::GetAttributes("$dd\nope") } catch { W "  GetAttributes missing ERR inner $($_.Exception.InnerException.GetType().FullName)" }
try { try { $null = [IO.File]::GetAttributes("$dd\nope") } catch [System.IO.FileNotFoundException] { W '  typed catch FileNotFound: caught' } } catch { W "  typed catch FNF NOT caught" }
icacls $dd /remove:d "$([Environment]::UserName)" | Out-Null; Remove-Item -Recurse -Force $dd
W "PATH entries: $(($env:Path -split ';').Count)"
foreach ($pp in $env:Path -split ';') { if ($pp) { try { $a = [IO.File]::GetAttributes($pp.Trim().Trim('"')); $null = [IO.Directory]::GetFiles($pp.Trim().Trim('"'), 'python3.14*.exe') } catch { W "  PATH entry ERR '$pp': $($_.Exception.InnerException.GetType().Name)" } } }
W 'done'
