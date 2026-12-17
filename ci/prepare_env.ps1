# Готовит VM похоже на ПК kaneki. Это НЕ часть проверяемой инструкции.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force C:\wt_results | Out-Null
function Log($m) { Write-Host $m; "$m" | Add-Content -Encoding UTF8 -LiteralPath C:\wt_results\prepare_env.txt }
Log "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version)"
Log "PowerShell: $($PSVersionTable.PSVersion)"

# Диск D:
if (-not (Test-Path D:\)) { New-Item -ItemType Directory -Force C:\ddrive | Out-Null; subst D: C:\ddrive; Log "D: создан через subst" } else { Log "D: есть" }

# Python 3.12.10 официальным установщиком (как у kaneki: только для пользователя, с лаунчером py)
$exe = "$env:RUNNER_TEMP\python-3.12.10-amd64.exe"
Invoke-WebRequest -UseBasicParsing https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe -OutFile $exe
$sig = Get-AuthenticodeSignature $exe
Log "py3.12.10 installer sig: $($sig.Status) $($sig.SignerCertificate.Subject)"
$p = Start-Process $exe -Wait -PassThru -ArgumentList '/quiet','InstallAllUsers=0','PrependPath=0','Include_launcher=1','InstallLauncherAllUsers=0','Include_test=0'
Log "py3.12.10 install exit $($p.ExitCode)"
foreach ($d in "$env:LOCALAPPDATA\Programs\Python\Launcher", "$env:WINDIR") {
  if (Test-Path "$d\py.exe") { Log "py.exe: $d"; Add-Content $env:GITHUB_PATH $d }
}
$py = (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Launcher\py.exe","$env:WINDIR\py.exe" -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
# На ПК kaneki Python 3.14 нет, а в образе раннера он предустановлен (hostedtoolcache, для всех).
# Прогон 3 показал: установщик 3.14.11 тогда удаляет чужой 3.14. Убираем его заранее, как на ПК.
foreach ($u in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall') {
  foreach ($e in @(Get-ChildItem -LiteralPath $u -ErrorAction SilentlyContinue)) {
    $dn = $e.GetValue('DisplayName', $null)
    if ($dn -and $dn -match '^Python 3\.14') {
      $q = $e.GetValue('QuietUninstallString', $null)
      if ($q) { Log "uninstall bundle: $dn :: $q"; cmd.exe /c "$q" | Out-Null; Log "  exit $LASTEXITCODE" }
    }
  }
}
for ($pass = 1; $pass -le 4; $pass++) {
  $left = 0
  foreach ($u in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
    # порядок: pip и stdlib раньше ядра (иначе LaunchConditions = 1603), ядро последним
    $ents = @(Get-ChildItem -LiteralPath $u -ErrorAction SilentlyContinue | Sort-Object { $d = $_.GetValue('DisplayName', ''); if ($d -match 'pip') {0} elseif ($d -match 'Standard Library') {1} elseif ($d -match 'Core') {9} else {5} })
    foreach ($e in $ents) {
      $dn = $e.GetValue('DisplayName', $null)
      if ($dn -and $dn -match '^Python 3\.14' -and $e.PSChildName -match '^\{') {
        $left++
        Start-Sleep -Seconds 5
        $pr = Start-Process msiexec.exe -ArgumentList "/x $($e.PSChildName) /qn /l*v C:\wt_results\msi_uninstall_${pass}_$($e.PSChildName).log" -Wait -PassThru
        Log "pass $pass uninstall msi: $dn $($e.PSChildName) exit $($pr.ExitCode)"
      }
    }
  }
  if ($left -eq 0) { break }
  Start-Sleep -Seconds 20
}
# Если MSI образа так и не удалились (1601 у документации/заголовков), убираем только их записи
# Uninstall, чтобы VM выглядела как ПК без 3.14. Это делается ТОЛЬКО на VM и записано в лог.
foreach ($u in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
  foreach ($e in @(Get-ChildItem -LiteralPath $u -ErrorAction SilentlyContinue)) {
    $dn = $e.GetValue('DisplayName', $null)
    if ($dn -and $dn -match '^Python 3\.14') { Log "VM-only: remove leftover uninstall entry $dn $($e.PSChildName)"; Remove-Item -Recurse -Force $e.PSPath }
  }
}
foreach ($k in 'HKLM:\SOFTWARE\Python\PythonCore\3.14', 'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore\3.14', 'HKCU:\Software\Python\PythonCore\3.14') {
  if (Test-Path $k) { Log "remove leftover key $k"; Remove-Item -Recurse -Force $k }
}
Log "py -0p:`n$(& $py -0p | Out-String)"
Log "py -3.12: $(& $py -3.12 -c 'import sys,platform;print(sys.executable, platform.python_version())')"
Log "Python314 dir exists before: $(Test-Path "$env:LOCALAPPDATA\Programs\Python\Python314")"

# Имитация старого бота D:\crypto_paper
$cp = 'D:\crypto_paper'
New-Item -ItemType Directory -Force "$cp\bot", "$cp\data\bot\live", "$cp\manual", "$cp\tools" | Out-Null
Set-Content -Encoding UTF8 "$cp\bot\live.py" "import time, os`nwhile True:`n    open(os.path.join(r'$cp', 'data', 'bot', 'live', 'heartbeat.txt'), 'w').write(str(time.time()))`n    time.sleep(2)"
Set-Content -Encoding UTF8 "$cp\start_bot.bat" '@echo off'
Set-Content -Encoding UTF8 "$cp\manual\a.json" '{}'
& $py -3.12 -m venv "$cp\.venv"
New-Item -ItemType Directory -Force C:\outside_target | Out-Null
Set-Content C:\outside_target\secret.txt 'outside'
cmd /c mklink /J "$cp\tools\junction_out" C:\outside_target | Out-Null
Log "junction: $((Get-Item "$cp\tools\junction_out").LinkType) -> $((Get-Item "$cp\tools\junction_out").Target)"
# «Бот» пишет в data каждые 2 с всё время прогона
Start-Process "$cp\.venv\Scripts\pythonw.exe" -ArgumentList '-I', "$cp\bot\live.py" -WindowStyle Hidden
Start-Sleep 3
Log "heartbeat: $(Test-Path "$cp\data\bot\live\heartbeat.txt")"

# Папка установки
New-Item -ItemType Directory -Force D:\crypto_platform | Out-Null
Copy-Item payload\requirements-py314.lock, payload\package.json, payload\package-lock.json, payload\verify_locks.py D:\crypto_platform\
Log "node: $(node --version) $(Get-Command node | Select-Object -ExpandProperty Source)"
Log "npm prefix: $(npm config get prefix)"
