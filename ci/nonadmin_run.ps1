# Выполняется ОТ ИМЕНИ обычного пользователя (без прав администратора). НЕ часть инструкции.
param([string]$NodeDir)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$global:R = 'C:\wt_results_user'
. "$PSScriptRoot\common.ps1"
try {
  S "пользователь: $(whoami); администратор: $(IsAdmin); профиль: $env:USERPROFILE; LOCALAPPDATA: $env:LOCALAPPDATA"
  (whoami /groups /fo csv | ConvertFrom-Csv | ForEach-Object { "$($_.'Group Name') | $($_.Attributes)" }) | Set-Content -Encoding UTF8 "$R\whoami_groups.txt"
  S "  группа Administrators включена в токен: $(@(whoami /groups | Select-String 'S-1-5-32-544' | Select-String 'Enabled group').Count -gt 0)"
  $env:Path = "$NodeDir;$env:Path"
  # Python 3.12.10 этим пользователем «только для себя» (лаунчер py.exe уже есть в C:\Windows, как у kaneki;
  # с Include_launcher=1 установщик под обычным пользователем зависал)
  S "старт $(Get-Date -Format HH:mm:ss)"
  $p = Start-Process 'C:\ci_share\python-3.12.10-amd64.exe' -PassThru -ArgumentList '/quiet', 'InstallAllUsers=0', 'PrependPath=0', 'Include_launcher=0', 'Include_test=0', "/log `"$R\py312_install.log`""
  if (-not $p.WaitForExit(5 * 60 * 1000)) { S 'установщик 3.12.10 висит 5 мин: остановлен'; $p.Kill() }
  S "py3.12.10 (обычный пользователь) exit $($p.ExitCode) $(Get-Date -Format HH:mm:ss)"
  $l = "$env:LOCALAPPDATA\Programs\Python\Launcher"
  if (Test-Path "$l\py.exe") { $env:Path = "$l;$env:Path" }
  $py = (Get-Command py.exe -CommandType Application | Select-Object -First 1).Source
  S "py.exe: $py; py -3.12: $(& $py -3.12 -c 'import sys;print(sys.executable)')"
  # Старый бот
  $cp = 'D:\crypto_paper'
  New-Item -ItemType Directory -Force "$cp\bot", "$cp\data\bot\live", "$cp\manual", "$cp\tools" | Out-Null
  Set-Content -Encoding UTF8 "$cp\bot\live.py" "import time, os`nwhile True:`n    open(os.path.join(r'$cp', 'data', 'bot', 'live', 'heartbeat.txt'), 'w').write(str(time.time()))`n    time.sleep(2)"
  Set-Content -Encoding UTF8 "$cp\start_bot.bat" '@echo off'
  & $py -3.12 -m venv "$cp\.venv"
  New-Item -ItemType Directory -Force D:\wt\outside_target | Out-Null
  cmd /c mklink /J "$cp\tools\junction_out" D:\wt\outside_target | Out-Null
  Start-Process "$cp\.venv\Scripts\pythonw.exe" -ArgumentList '-I', "$cp\bot\live.py" -WindowStyle Hidden
  & "$PSScriptRoot\hostile.ps1" -UserOnly
  Set-Location 'C:\ci_share'
  & "$PSScriptRoot\all.ps1" -Results $R -NonAdmin
  $code = $LASTEXITCODE      # rev7.2: all.ps1 возвращает 1 при любом FAIL
} catch { S "CRASH FAIL | nonadmin_run упал | $_ | $($_.ScriptStackTrace)"; $code = 1 }
exit $code
