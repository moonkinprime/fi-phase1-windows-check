# Задание «обычный пользователь»: администратор VM готовит машину и запускает весь прогон от имени
# нового локального пользователя БЕЗ прав администратора (задача планировщика, RunLevel Limited).
# Изменения прав (пользователь, право входа как пакетное задание, ACL папок) делаются ТОЛЬКО на VM.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$global:R = 'C:\wt_results'
New-Item -ItemType Directory -Force $R | Out-Null
. "$PSScriptRoot\common.ps1"
S "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version)"
# 1. Предустановленный в образе Python 3.14 убрать (на ПК kaneki его нет)
Remove-Python314 -logdir $R
# 2. Общие файлы: скрипты, полезная нагрузка, установщик Python 3.12.10
$share = 'C:\ci_share'
New-Item -ItemType Directory -Force $share | Out-Null
Copy-Item -Recurse -Force ci, payload $share
Invoke-WebRequest -UseBasicParsing https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe -OutFile "$share\python-3.12.10-amd64.exe"
# 3. Пользователь
$u = 'ciuser'
$pw = 'Ci!' + [guid]::NewGuid().ToString('N').Substring(0, 16) + 'a9Z'
$lu = New-LocalUser -Name $u -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires -Description 'CI standard user'
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $u      # Users (обычные пользователи)
$sid = $lu.SID.Value
$grp = @(Get-LocalGroup | Where-Object { @(Get-LocalGroupMember -Group $_ -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $sid }).Count } | ForEach-Object { "$($_.Name) ($($_.SID))" })
S "пользователь $u $sid; локальные группы: $($grp -join ', ')"
# право «Вход в качестве пакетного задания» только этому пользователю (нужно задаче планировщика с паролем)
secedit /export /cfg "$share\sec.inf" /areas USER_RIGHTS | Out-Null
$inf = Get-Content "$share\sec.inf"
if ($inf -match '^SeBatchLogonRight') { $inf = $inf -replace '^(SeBatchLogonRight\s*=\s*.*)$', "`$1,*$sid" } else { $inf = $inf -replace '^\[Privilege Rights\]$', "[Privilege Rights]`r`nSeBatchLogonRight = *$sid" }
$inf | Set-Content -Encoding Unicode "$share\sec2.inf"
secedit /configure /db "$share\sec.sdb" /cfg "$share\sec2.inf" /areas USER_RIGHTS | Out-Null
S "secedit exit $LASTEXITCODE"
# 4. Папки: D:\crypto_platform (только файлы из payload), D:\crypto_paper, D:\wt, результаты
New-Item -ItemType Directory -Force D:\crypto_platform, D:\crypto_paper, D:\wt, C:\wt_results_user | Out-Null
Copy-Item payload\requirements-py314.lock, payload\package.json, payload\package-lock.json, payload\verify_locks.py D:\crypto_platform\
foreach ($d in 'D:\crypto_platform', 'D:\crypto_paper', 'D:\wt', 'C:\wt_results_user') { icacls $d /grant "${u}:(OI)(CI)M" | Out-Null }
icacls $share /grant "${u}:(OI)(CI)RX" | Out-Null
# 5. Враждебные файлы настроек машины (ProgramData\pip\pip.ini, глобальные npmrc, C:\evil_*)
& "$PSScriptRoot\hostile.ps1"
# 6. Запуск от имени пользователя. Сначала Start-Process -Credential (тот же интерактивный сеанс раннера:
#    установщикам Python нужен оконный сеанс, в задаче планировщика они падают с 1459), запасной путь:
#    задача планировщика с RunLevel Limited.
$nodeDir = Split-Path (Get-Command node.exe).Source
$cred = New-Object System.Management.Automation.PSCredential($u, (ConvertTo-SecureString $pw -AsPlainText -Force))
$argl = "-NoProfile -ExecutionPolicy Bypass -File $share\ci\nonadmin_run.ps1 -NodeDir `"$nodeDir`""
$t0 = Get-Date
try {
  $pr = Start-Process powershell.exe -Credential $cred -LoadUserProfile -WorkingDirectory $share -ArgumentList $argl -WindowStyle Hidden -PassThru
  S "Start-Process -Credential: PID $($pr.Id) $(Get-Date -Format HH:mm:ss)"
  if (-not $pr.WaitForExit(55 * 60 * 1000)) { S 'истекло время ожидания'; $pr.Kill() }
  S "процесс пользователя завершён: код $($pr.ExitCode), $([int]((Get-Date) - $t0).TotalMinutes) мин"
} catch {
  S "Start-Process -Credential не сработал: $_ ; запасной путь: задача планировщика"
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argl
  $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 55) -AllowStartIfOnBatteries
  Register-ScheduledTask -TaskName ci_nonadmin -Action $act -Settings $set -User $u -Password $pw -RunLevel Limited | Out-Null
  Start-ScheduledTask -TaskName ci_nonadmin
  do { Start-Sleep 20; $st = (Get-ScheduledTask -TaskName ci_nonadmin).State } while ($st -eq 'Running' -and ((Get-Date) - $t0).TotalMinutes -lt 56)
  S "задача завершена: состояние $st, LastTaskResult $((Get-ScheduledTaskInfo -TaskName ci_nonadmin).LastTaskResult)"
}
New-Item -ItemType Directory -Force "$R\nonadmin" | Out-Null
Copy-Item -Force C:\wt_results_user\* "$R\nonadmin\" -ErrorAction SilentlyContinue
Get-ChildItem D:\crypto_platform -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.txt', '.log', '.json' -and $_.Name -notlike 'snapshot_*.json' -and $_.Name -notlike 'package*.json' -and $_.Length -lt 20MB } | Copy-Item -Destination "$R\nonadmin\"
