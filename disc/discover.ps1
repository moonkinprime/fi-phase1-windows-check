# Разведка для rev6 (НЕ часть инструкции): хеши python.exe 3.14.11, подпись node.exe, npm-self, настройки npm на раннере.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$R = 'C:\disc'; New-Item -ItemType Directory -Force $R | Out-Null
function L($m) { Write-Host $m; "$m" | Add-Content -Encoding UTF8 "$R\disc.txt" }
L "OS $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version) PS $($PSVersionTable.PSVersion)"
L "whoami: $(whoami); admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
L "---- env npm/pip/node/proxy"
Get-ChildItem Env: | Where-Object { $_.Name -match '^(npm_|NPM_|PIP_|NODE_|HTTP|HTTPS|ALL_PROXY|NO_PROXY|REQUESTS_|CURL_|SSL_)' } | ForEach-Object { L "  $($_.Name)=$($_.Value)" }
foreach ($s in 'User','Machine') { foreach ($n in 'NPM_CONFIG_PREFIX','npm_config_prefix','PIP_NO_INPUT') { L "  [$s] $n = $([Environment]::GetEnvironmentVariable($n,$s))" } }
$node = (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
L "node: $node $(& $node --version)"
$s = Get-AuthenticodeSignature $node
L "node sig: $($s.Status) | $($s.SignerCertificate.Subject) | $($s.SignerCertificate.Thumbprint)"
$npmc = (Get-Command npm.cmd -CommandType Application | Select-Object -First 1).Source
L "npm.cmd: $npmc (all: $((Get-Command npm.cmd -All -CommandType Application | ForEach-Object Source) -join '; '))"
$npmdir = Join-Path (Split-Path $node) 'node_modules\npm'
L "npm dir: $npmdir; builtin npmrc exists: $(Test-Path "$npmdir\npmrc")"
if (Test-Path "$npmdir\npmrc") { L "builtin npmrc:`n$(Get-Content -Raw "$npmdir\npmrc")" }
L "npm config ls:`n$(& $npmc config ls 2>&1 | Out-String)"
$py = 'C:\hostedtoolcache\windows\Python\3.13.*\x64\python.exe'
$py = (Get-Item $py | Select-Object -First 1).FullName
L "py for verify: $py"
& $py -I -B "$PSScriptRoot\verify_locks.py" npm-self $npmdir --expect=aa3966e7bf1c7ff9c59872471b02057cbd8675b22dadb51229a34250caabf3c2 --list 2>&1 | Set-Content -Encoding UTF8 "$R\npm_self.txt"
L "npm-self: $(Get-Content "$R\npm_self.txt" | Select-String -Pattern 'отпечаток|RESULT|FAIL' | Select-Object -First 5 | Out-String)"
L "---- WindowsInstaller COM ProductsEx"
try {
  $wi = New-Object -ComObject WindowsInstaller.Installer
  foreach ($q in @(@('', 3), @($null, 4))) {
    try {
      $prods = $wi.GetType().InvokeMember('ProductsEx', 'GetProperty', $null, $wi, @('', $q[0], $q[1]))
      $n = 0
      foreach ($p in @($prods)) { $n++; $code = $p.GetType().InvokeMember('ProductCode', 'GetProperty', $null, $p, $null); $name = $p.GetType().InvokeMember('InstallProperty', 'GetProperty', $null, $p, @('ProductName')); if ($name -match 'Python') { L "  ctx $($q[1]): $code $name" } }
      L "  ctx $($q[1]): total $n"
    } catch { L "  ctx $($q[1]) ERROR: $($_.Exception.InnerException.Message) | $($_.Exception.Message)" }
  }
} catch { L "COM error $_" }
L "---- Appx"; try { L "  $(@(Get-AppxPackage -Name 'PythonSoftwareFoundation.Python*' -ErrorAction Stop).Count) packages" } catch { L "  Appx ERROR $_" }
L "---- Package Cache"
foreach ($pc in "$env:ProgramData\Package Cache", "$env:LOCALAPPDATA\Package Cache") { if (Test-Path $pc) { Get-ChildItem $pc -Directory -ErrorAction SilentlyContinue | ForEach-Object { $f = @(Get-ChildItem $_.FullName -File -ErrorAction SilentlyContinue | ForEach-Object Name); if (($f -join ' ') -match 'python|core\.msi|v3\.') { L "  $($_.FullName): $($f -join ', ')" } } } }
L "---- py -0p"; L (& C:\Windows\py.exe -0p 2>&1 | Out-String)
L "---- PEP514"; foreach ($r in 'HKCU:\Software\Python','HKLM:\SOFTWARE\Python','HKLM:\SOFTWARE\WOW6432Node\Python') { if (Test-Path $r) { Get-ChildItem $r -Recurse -Depth 1 | ForEach-Object { L "  $($_.Name)" } } }
L "---- install 3.14.11 per-user into temp dir (hash discovery)"
$exe = "$env:RUNNER_TEMP\python-3.14.11-amd64.exe"
Invoke-WebRequest -UseBasicParsing https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe -OutFile $exe
L "installer sha256 $((Get-FileHash $exe).Hash.ToLower())"
$t = "$env:LOCALAPPDATA\Programs\Python\Python314disc"
$p = Start-Process $exe -Wait -PassThru -ArgumentList '/quiet', "/log `"$R\inst.log`"", "TargetDir=`"$t`"", 'InstallAllUsers=0','PrependPath=0','AppendPath=0','Include_launcher=0','InstallLauncherAllUsers=0','AssociateFiles=0','Shortcuts=0','Include_test=0','Include_doc=0','Include_tcltk=0','Include_debug=0','Include_symbols=0'
L "install exit $($p.ExitCode)"
foreach ($f in 'python.exe','pythonw.exe','python314.dll','python3.dll','vcruntime140.dll','vcruntime140_1.dll') { if (Test-Path "$t\$f") { $sg = Get-AuthenticodeSignature "$t\$f"; L "  $f $((Get-FileHash "$t\$f").Hash.ToLower()) $($sg.Status) $($sg.SignerCertificate.Subject)" } else { L "  $f MISSING" } }
L "  files in target: $(@(Get-ChildItem -Recurse -File $t).Count)"
