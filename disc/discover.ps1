# Разведка для rev6 (НЕ часть инструкции): хеши python.exe 3.14.11, подпись node.exe, npm-self, настройки npm на раннере.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$R = 'C:\disc'; New-Item -ItemType Directory -Force $R | Out-Null
$U = New-Object System.Text.UTF8Encoding $false
function L($m) { Write-Host $m; [IO.File]::AppendAllText("$R\disc.txt", "$m`r`n", $U) }
L "OS $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version) PS $($PSVersionTable.PSVersion)"
L "whoami: $(whoami); admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
L "---- env npm/pip/node/proxy"
Get-ChildItem Env: | Where-Object { $_.Name -match '^(npm_|NPM_|PIP_|NODE_|HTTP|HTTPS|ALL_PROXY|NO_PROXY|REQUESTS_|CURL_|SSL_)' } | ForEach-Object { L "  $($_.Name)=$($_.Value)" }
foreach ($s in 'User','Machine') { foreach ($n in 'NPM_CONFIG_PREFIX','npm_config_prefix','PIP_NO_INPUT') { L "  [$s] $n = $([Environment]::GetEnvironmentVariable($n,$s))" } }
$node = (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
L "node: $node $(& $node --version)"
$s = Get-AuthenticodeSignature $node
L "node.exe sha256: $((Get-FileHash $node).Hash.ToLower())"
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
L "---- PEP514"; foreach ($rr in 'HKCU:\Software\Python','HKLM:\SOFTWARE\Python','HKLM:\SOFTWARE\WOW6432Node\Python') { if (Test-Path $rr) { Get-ChildItem $rr -Recurse -Depth 1 | ForEach-Object { L "  $($_.Name)" } } }
L "---- install 3.14.11 per-user into temp dir (hash discovery)"
$exe = "$env:RUNNER_TEMP\python-3.14.11-amd64.exe"
Invoke-WebRequest -UseBasicParsing https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe -OutFile $exe
L "installer sha256 $((Get-FileHash $exe).Hash.ToLower())"
$t = "$env:LOCALAPPDATA\Programs\Python\Python314disc"
$p = Start-Process $exe -Wait -PassThru -ArgumentList '/quiet', "/log `"$R\inst.log`"", "TargetDir=`"$t`"", 'InstallAllUsers=0','PrependPath=0','AppendPath=0','Include_launcher=0','InstallLauncherAllUsers=0','AssociateFiles=0','Shortcuts=0','Include_test=0','Include_doc=0','Include_tcltk=0','Include_debug=0','Include_symbols=0'
L "install exit $($p.ExitCode)"
foreach ($f in 'python.exe','pythonw.exe','python314.dll','python3.dll','vcruntime140.dll','vcruntime140_1.dll') { if (Test-Path "$t\$f") { $sg = Get-AuthenticodeSignature "$t\$f"; L "  $f $((Get-FileHash "$t\$f").Hash.ToLower()) $($sg.Status) $($sg.SignerCertificate.Subject)" } else { L "  $f MISSING" } }
L "  files in target: $(@(Get-ChildItem -Recurse -File $t).Count)"

L "---- Products (classic)"
try { $wi = New-Object -ComObject WindowsInstaller.Installer; $codes = $wi.GetType().InvokeMember('Products','GetProperty',$null,$wi,$null); $n=0; foreach ($c in @($codes)) { $n++; $nm = $wi.GetType().InvokeMember('ProductInfo','GetProperty',$null,$wi,@($c,'ProductName')); if ($nm -match 'Python') { L "  $c $nm" } }; L "  total $n" } catch { L "  ERROR $($_.Exception.Message)" }
L "---- Node MSI administrative extract"
$msi = "$env:RUNNER_TEMP\node-v24.18.1-x64.msi"
Invoke-WebRequest -UseBasicParsing https://nodejs.org/dist/v24.18.1/node-v24.18.1-x64.msi -OutFile $msi
L "msi sha256 $((Get-FileHash $msi).Hash.ToLower()) (SHASUMS256: af4a0651a26f04ac240f00fec872f305547ca2aa56301c41dfd63a29eb2ab836)"
$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/a `"$msi`" /qn TARGETDIR=C:\nodemsi /l*v C:\disc\nodemsi.log"
L "msiexec /a exit $($p.ExitCode)"
$ne = @(Get-ChildItem C:\nodemsi -Recurse -Filter node.exe | Select-Object -First 1)
if ($ne) {
  L "msi node.exe $($ne[0].FullName) $((Get-FileHash $ne[0].FullName).Hash.ToLower())"
  $nd = Join-Path $ne[0].DirectoryName 'node_modules\npm'
  & $py -I -B "$PSScriptRoot\verify_locks.py" npm-self $nd --expect=26d423cde0e46ba9fb9888877da107f08f54723254d74e444a06d5d4f43d9188 --list 2>&1 | Set-Content -Encoding UTF8 "$R\npm_self_msi.txt"
  L "msi npm-self: $(Get-Content "$R\npm_self_msi.txt" | Select-String -Pattern 'отпечаток|RESULT' | Out-String)"
  if (Test-Path "$nd\npmrc") { L "msi builtin npmrc: $(Get-Content -Raw "$nd\npmrc")" } else { L "msi: no builtin npmrc" }
}
