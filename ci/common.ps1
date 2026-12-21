# Общие функции CI (НЕ часть инструкции).
$global:U8 = New-Object System.Text.UTF8Encoding $false
function global:S($m) { Write-Host $m; [IO.File]::AppendAllText("$global:R\summary.txt", "$m`r`n", $global:U8) }
function global:IsAdmin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

function global:Sys-State {
  # Независимый от инструкции снимок системных настроек (для сравнения до/после всего прогона)
  $l = New-Object System.Collections.Generic.List[string]
  foreach ($sc in 'User', 'Machine') { foreach ($v in 'Path', 'PATHEXT', 'PYTHONPATH', 'PIP_CONFIG_FILE', 'NODE_OPTIONS', 'NPM_CONFIG_PREFIX') { $l.Add("ENV $sc $v = " + [Environment]::GetEnvironmentVariable($v, $sc)) } }
  foreach ($h in 'HKCU:\Software\Classes', 'HKLM:\SOFTWARE\Classes') {
    foreach ($k in @(Get-ChildItem -LiteralPath $h -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^(\.py[a-z]*|Python\..*|\.js|\.cmd|\.ps1|JSFile|Microsoft\.PowerShellScript.*)$' })) {
      $l.Add("CLASS $($k.Name) = $($k.GetValue(''))")
      foreach ($sk in @(Get-ChildItem -LiteralPath $k.PSPath -Recurse -ErrorAction SilentlyContinue)) { foreach ($n in $sk.GetValueNames()) { $l.Add("CLASSVAL $($sk.Name) [$n] = $($sk.GetValue($n))") } }
    }
  }
  foreach ($u in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
    foreach ($e in @(Get-ChildItem -LiteralPath $u -ErrorAction SilentlyContinue)) { $d = $e.GetValue('DisplayName', $null); if ($d) { $l.Add("UNINSTALL $u $d") } }
  }
  foreach ($r in 'HKCU:\Software\Python', 'HKLM:\SOFTWARE\Python') { foreach ($k in @(Get-ChildItem -LiteralPath $r -Recurse -ErrorAction SilentlyContinue)) { $l.Add("PYKEY $($k.Name)") } }
  foreach ($d in 'C:\npm\prefix\node_modules', "$env:APPDATA\npm\node_modules", "$env:ProgramFiles\nodejs\node_modules") {
    foreach ($x in @(Get-ChildItem -LiteralPath $d -ErrorAction SilentlyContinue)) { $l.Add("NPMGLOBAL $d\$($x.Name)") }
  }
  foreach ($f in "$env:WINDIR\py.exe", "$env:WINDIR\pyw.exe") { if (Test-Path $f) { $l.Add("FILE $f $((Get-FileHash $f).Hash)") } }
  $l.Add("ASSOC " + ((cmd.exe /c 'assoc .py 2>&1') -join ' ')); $l.Add("FTYPE " + ((cmd.exe /c 'ftype Python.File 2>&1') -join ' '))
  return ,@($l | Sort-Object -Unique)
}

function global:Packed($guid) {
  $g = $guid.Trim('{}').Replace('-', '')
  $r = { param($s) -join ($s.ToCharArray()[($s.Length - 1)..0]) }
  $p = (& $r $g.Substring(0, 8)) + (& $r $g.Substring(8, 4)) + (& $r $g.Substring(12, 4))
  for ($i = 16; $i -lt 32; $i += 2) { $p += $g[$i + 1]; $p += $g[$i] }
  return $p
}
function global:MsiPython314 {
  $wi = New-Object -ComObject WindowsInstaller.Installer
  $o = @()
  foreach ($c in @($wi.GetType().InvokeMember('Products', 'GetProperty', $null, $wi, $null))) {
    $n = $wi.GetType().InvokeMember('ProductInfo', 'GetProperty', $null, $wi, @($c, 'ProductName'))
    if ($n -match '^Python 3\.14') { $o += [pscustomobject]@{ Code = $c; Name = $n } }
  }
  return $o
}
function global:Remove-Python314 {
  # ТОЛЬКО для одноразовой VM: убрать предустановленный в образе раннера Python 3.14 (на ПК kaneki его нет).
  param([string]$logdir)
  foreach ($u in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall') {
    foreach ($e in @(Get-ChildItem -LiteralPath $u -ErrorAction SilentlyContinue)) {
      $dn = $e.GetValue('DisplayName', $null); $q = $e.GetValue('QuietUninstallString', $null)
      if ($dn -match '^Python 3\.14' -and $q) { S "  cleanup bundle: $dn"; cmd.exe /c "$q" | Out-Null; S "    exit $LASTEXITCODE" }
    }
  }
  $order = { param($n) if ($n -match 'pip') {0} elseif ($n -match 'Standard Library') {1} elseif ($n -match 'Documentation') {2} elseif ($n -match 'Development') {3} elseif ($n -match 'Tcl') {4} elseif ($n -match 'Test') {5} elseif ($n -match 'Executables') {6} elseif ($n -match 'Core') {9} else {7} }
  for ($pass = 1; $pass -le 2; $pass++) {
    $ps = @(MsiPython314 | Sort-Object { & $order $_.Name })
    if ($ps.Count -eq 0) { break }
    foreach ($p in $ps) {
      $pr = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/x $($p.Code) /qn /norestart /l*v `"$logdir\msi_x_${pass}_$($p.Code).log`""
      S "  cleanup pass $pass msiexec /x $($p.Name) $($p.Code) -> $($pr.ExitCode)"
      Start-Sleep -Seconds 3
    }
  }
  # Что не удалилось (в образе это MSI документации/заголовков: 1603, внутренняя ошибка MSI 0xc00000fd),
  # снимаем с регистрации вручную. Это делается только на VM; на ПК так делать нельзя.
  foreach ($p in @(MsiPython314)) {
    $pk = Packed $p.Code
    S "  cleanup VM-only: снять регистрацию MSI $($p.Name) $($p.Code) (packed $pk)"
    foreach ($k in "HKLM:\SOFTWARE\Classes\Installer\Products\$pk", "HKLM:\SOFTWARE\Classes\Installer\Features\$pk",
                   "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products\$pk",
                   "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($p.Code)") {
      if (Test-Path -LiteralPath $k) { Remove-Item -LiteralPath $k -Recurse -Force; S "    удалено $k" }
    }
    foreach ($uc in @(Get-ChildItem 'HKLM:\SOFTWARE\Classes\Installer\UpgradeCodes' -ErrorAction SilentlyContinue)) {
      if ($uc.GetValueNames() -contains $pk) { Remove-ItemProperty -LiteralPath $uc.PSPath -Name $pk -Force; S "    удалено значение $pk в $($uc.PSChildName)" }
    }
  }
  foreach ($u in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall') {
    foreach ($e in @(Get-ChildItem -LiteralPath $u -ErrorAction SilentlyContinue)) { if ($e.GetValue('DisplayName', '') -match '^Python 3\.14') { S "  cleanup VM-only: запись Uninstall $($e.GetValue('DisplayName'))"; Remove-Item -LiteralPath $e.PSPath -Recurse -Force } }
  }
  foreach ($k in 'HKLM:\SOFTWARE\Python\PythonCore\3.14', 'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore\3.14', 'HKCU:\Software\Python\PythonCore\3.14') { if (Test-Path $k) { S "  cleanup VM-only: ключ $k"; Remove-Item -Recurse -Force $k } }
  foreach ($pc in "$env:ProgramData\Package Cache", "$env:LOCALAPPDATA\Package Cache") {
    foreach ($d in @(Get-ChildItem -LiteralPath $pc -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'v3\.14\.' -or @(Get-ChildItem $_.FullName -Filter 'python-3.14*.exe' -ErrorAction SilentlyContinue).Count })) { S "  cleanup VM-only: Package Cache $($d.FullName)"; Remove-Item -Recurse -Force $d.FullName }
  }
}

function global:Tree-Digest([string]$root) {
  # rev7.5: независимый от инструкции отпечаток папки: число файлов и SHA-256 списка «путь|размер|SHA-256»
  $sha = [Security.Cryptography.SHA256]::Create(); $l = New-Object System.Collections.Generic.List[string]
  foreach ($f in [IO.Directory]::GetFiles($root, '*', 'AllDirectories')) {
    $s = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite'); try { $h = [BitConverter]::ToString($sha.ComputeHash($s)); $n = $s.Length } finally { $s.Dispose() }
    $l.Add("$f|$n|$h")
  }
  $l.Sort([StringComparer]::Ordinal)
  return "$($l.Count) файлов, " + [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($l -join "`n")))).Replace('-', '').ToLower().Substring(0, 32)
}
function global:Use-SingleNode {
  # Только VM: у раннера кроме выбранного Node есть предустановленный Node в C:\Program Files\nodejs со своим npm в PATH.
  # На ПК kaneki Node один. Из PATH ЭТОГО процесса убираются папки с npm, кроме папки выбранного node.exe
  # (что инструкция останавливается при втором npm в PATH, проверяет тест R7 A6).
  $nd = (Split-Path (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source).TrimEnd('\')
  $k2 = @(); $dropped = @()
  foreach ($pp in @($env:Path -split ';')) {
    if (-not $pp) { continue }
    $hasNpm = @('npm.cmd', 'npm.ps1', 'npm.exe', 'npm.bat', 'npm') | Where-Object { try { Test-Path -LiteralPath ([IO.Path]::Combine($pp, $_)) -PathType Leaf } catch { $false } }
    if ($hasNpm -and $pp.TrimEnd('\') -ine $nd) { $dropped += $pp } else { $k2 += $pp }
  }
  $env:Path = $k2 -join ';'
  $global:SHARED_CI = $nd   # rev7.5: это общий Node «как на ПК» (24.18.1); инструкция должна поставить свой и не тронуть этот
  S "  VM: общий Node $nd; убраны из PATH процесса папки с другим npm: $($dropped -join ', ')"
}
