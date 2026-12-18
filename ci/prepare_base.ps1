# Готовит VM похоже на ПК kaneki (админ-задание). НЕ часть проверяемой инструкции.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$global:R = 'C:\wt_results'
New-Item -ItemType Directory -Force $R | Out-Null
. "$PSScriptRoot\common.ps1"
S "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version); PowerShell $($PSVersionTable.PSVersion); user $(whoami); admin $(IsAdmin)"
S "D: $(if (Test-Path D:\) {'есть'} else {'НЕТ'})"
Get-ChildItem Env: | Where-Object { $_.Name -match '^(npm_|NPM_|PIP_|NODE_|PYTHON)' } | ForEach-Object { S "  env раннера: $($_.Name)=$($_.Value)" }
# Python 3.12.10 только для пользователя, с лаунчером py (как у kaneki)
$exe = "$env:RUNNER_TEMP\python-3.12.10-amd64.exe"
Invoke-WebRequest -UseBasicParsing https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe -OutFile $exe
$p = Start-Process $exe -Wait -PassThru -ArgumentList '/quiet','InstallAllUsers=0','PrependPath=0','Include_launcher=1','InstallLauncherAllUsers=0','Include_test=0'
S "py3.12.10 install exit $($p.ExitCode)"
foreach ($d in "$env:LOCALAPPDATA\Programs\Python\Launcher", "$env:WINDIR") { if (Test-Path "$d\py.exe") { S "py.exe: $d"; Add-Content $env:GITHUB_PATH $d } }
$py = (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Launcher\py.exe","$env:WINDIR\py.exe" -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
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
Start-Process "$cp\.venv\Scripts\pythonw.exe" -ArgumentList '-I', "$cp\bot\live.py" -WindowStyle Hidden
Start-Sleep 3
S "heartbeat бота: $(Test-Path "$cp\data\bot\live\heartbeat.txt")"
New-Item -ItemType Directory -Force D:\crypto_platform | Out-Null
Copy-Item payload\requirements-py314.lock, payload\package.json, payload\package-lock.json, payload\verify_locks.py D:\crypto_platform\
S "node: $(node --version) $((Get-Command node).Source)"
