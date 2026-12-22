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
# rev7.2 (тест R72 F3 под обычным пользователем): папка в ProgramData\Package Cache, которой ciuser позже сам
# запретит чтение. Обычный пользователь не может создавать там папки, поэтому её создаёт администратор VM и даёт
# ciuser полный доступ к ней (чтобы он мог поставить и снять запрет). Имя не v3.14: основной прогон её читает и
# ничего не находит.
$pcU = Join-Path $env:ProgramData 'Package Cache\wt72_userdeny'
New-Item -ItemType Directory -Force $pcU | Out-Null
icacls $pcU /grant "${u}:(OI)(CI)F" | Out-Null
S "  папка для теста F3: $pcU (ciuser: F)"
Set-PcQuirksMachine -user $u      # rev7.6: остатки Python 3.14 как на ПК kaneki; ciuser может их прочитать и потом убрать
# 4b. Windows Server по умолчанию запрещает обычным пользователям ставить MSI «для себя» (журнал MSI:
#     Machine policy value 'DisableMsi' is 1 -> установщик Python вернул 1625). На Windows 10/11 (клиент)
#     по умолчанию это разрешено. Только на VM ставим клиентское значение политики DisableMSI=0.
$ip = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
S "политика DisableMSI до: $((Get-ItemProperty -LiteralPath $ip -ErrorAction SilentlyContinue).DisableMSI) (пусто = не задана, на Server действует 1)"
New-Item -Force -Path $ip -ErrorAction SilentlyContinue | Out-Null
New-ItemProperty -LiteralPath $ip -Name DisableMSI -PropertyType DWord -Value 0 -Force | Out-Null
S "политика DisableMSI (только VM): $((Get-ItemProperty -LiteralPath $ip).DisableMSI) = как на Windows 10/11 по умолчанию"
# 5. Враждебные файлы настроек машины (ProgramData\pip\pip.ini, глобальные npmrc, C:\evil_*)
& "$PSScriptRoot\hostile.ps1"
# 6. Запуск от имени пользователя. Сначала Start-Process -Credential (тот же интерактивный сеанс раннера:
#    установщикам Python нужен оконный сеанс, в задаче планировщика они падают с 1459), запасной путь:
#    задача планировщика с RunLevel Limited.
$nodeDir = Split-Path (Get-Command node.exe).Source
$cred = New-Object System.Management.Automation.PSCredential($u, (ConvertTo-SecureString $pw -AsPlainText -Force))
$argl = "-NoProfile -ExecutionPolicy Bypass -File $share\ci\nonadmin_run.ps1 -NodeDir `"$nodeDir`""
$t0 = Get-Date
S "сеанс раннера: SessionId $((Get-Process -Id $PID).SessionId), UserInteractive $([Environment]::UserInteractive)"
$us = 'C:\wt_results_user\summary.txt'
function Show-UserProgress([ref]$seen) {
  # ход прогона пользователя виден в журнале задания (на случай зависания)
  if (Test-Path $us) { $l = @(Get-Content -Encoding UTF8 $us); if ($l.Count -gt $seen.Value) { $l[$seen.Value..($l.Count - 1)] | ForEach-Object { Write-Host "  [ciuser] $_" }; $seen.Value = $l.Count } }
}
function Show-UserProcs {
  foreach ($p in @(Get-CimInstance Win32_Process)) {
    $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue
    if ($o -and $o.User -eq $u) { S "    процесс ciuser: $($p.ProcessId) $($p.Name) $($p.CommandLine)" }
    if ($p.Name -match '^WerFault') { S "    WerFault: $($p.ProcessId) $($p.CommandLine)" }
  }
}
$seen = 0; $done = $false
# rev7.5: предел ожидания (не условие теста). В VM Windows 11 тот же прогон идёт вдвое дольше, чем на Server: №18 и №20 уложились
# в 40 минут впритык, а №21 (в 7.5 тестов больше) был остановлен на середине без единой ошибки зависания. На Server прежние 4 и 40
$w11 = (Get-CimInstance Win32_OperatingSystem).ProductType -eq 1
$limStart = if ($w11) { 12 } else { 4 }; $limAll = if ($w11) { 110 } else { 40 }
S "предел ожидания прогона пользователя: начало $limStart мин, всего $limAll мин"
try {
  $pr = Start-Process powershell.exe -Credential $cred -LoadUserProfile -WorkingDirectory $share -ArgumentList $argl -WindowStyle Hidden -PassThru
  S "Start-Process -Credential: PID $($pr.Id) $(Get-Date -Format HH:mm:ss)"
  while (-not $pr.WaitForExit(30000)) {
    Show-UserProgress ([ref]$seen)
    $min = ((Get-Date) - $t0).TotalMinutes
    if (($min -gt $limStart -and -not (Test-Path $us)) -or $min -gt $limAll) { S "нет хода прогона ($([int]$min) мин): процессы:"; Show-UserProcs; $pr.Kill(); throw 'процесс пользователя не продвигается' }
  }
  Show-UserProgress ([ref]$seen)
  $global:USER_EXIT = $pr.ExitCode
  S "процесс пользователя завершён: код $($pr.ExitCode), $([int]((Get-Date) - $t0).TotalMinutes) мин"
  $done = Test-Path $us
  if (-not $done) { throw 'процесс пользователя завершился, не начав прогон' }
} catch {
  S "Start-Process -Credential не сработал: $_ ; запасной путь: задача планировщика"
  # всё, что успел запустить первый путь, остановить; папки вернуть в исходное состояние (только VM)
  foreach ($p in @(Get-CimInstance Win32_Process)) { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue; if ($o -and $o.User -eq $u) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } }
  Start-Sleep 3
  New-Item -ItemType Directory -Force "$R\nonadmin_try1" | Out-Null
  Copy-Item -Force C:\wt_results_user\* "$R\nonadmin_try1\" -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force C:\wt_results_user\*, D:\crypto_platform\*, D:\crypto_paper\*, D:\wt\* -ErrorAction SilentlyContinue
  Copy-Item payload\requirements-py314.lock, payload\package.json, payload\package-lock.json, payload\verify_locks.py D:\crypto_platform\
  $t1 = Get-Date; $seen = 0
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argl
  $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $limAll) -AllowStartIfOnBatteries
  Register-ScheduledTask -TaskName ci_nonadmin -Action $act -Settings $set -User $u -Password $pw -RunLevel Limited | Out-Null
  Start-ScheduledTask -TaskName ci_nonadmin
  do { Start-Sleep 30; Show-UserProgress ([ref]$seen); $st = (Get-ScheduledTask -TaskName ci_nonadmin).State } while ($st -eq 'Running' -and ((Get-Date) - $t1).TotalMinutes -lt ($limAll + 1))
  if ($st -eq 'Running') { S 'задача: истекло время, процессы:'; Show-UserProcs }
  S "задача завершена: состояние $st, LastTaskResult $((Get-ScheduledTaskInfo -TaskName ci_nonadmin).LastTaskResult)"
}
New-Item -ItemType Directory -Force "$R\nonadmin" | Out-Null
Copy-Item -Force C:\wt_results_user\* "$R\nonadmin\" -ErrorAction SilentlyContinue
Get-ChildItem D:\crypto_platform -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.txt', '.log', '.json' -and $_.Name -notlike 'snapshot_*.json' -and $_.Name -notlike 'package*.json' -and $_.Length -lt 20MB } | Copy-Item -Destination "$R\nonadmin\"
# rev7.2: итог прогона обычного пользователя решает исход задания (раньше задание было зелёным при любых FAIL)
$sumU = "$R\nonadmin\summary.txt"
$okU = (Test-Path -LiteralPath $sumU) -and (Select-String -LiteralPath $sumU -Pattern '^ИТОГ CI: OK' -Quiet)
$failU = if (Test-Path -LiteralPath $sumU) { @(Select-String -LiteralPath $sumU -Pattern '^\S+ FAIL' | ForEach-Object { $_.Line }) } else { @('нет summary.txt') }
S "обычный пользователь: код процесса $global:USER_EXIT; ИТОГ CI: $(if ($okU) { 'OK' } else { 'FAIL' }); строк FAIL $($failU.Count)"
if (-not $okU -or $failU.Count -gt 0 -or ($null -ne $global:USER_EXIT -and $global:USER_EXIT -ne 0)) {
  foreach ($x in ($failU | Select-Object -First 20)) { S "  $x" }
  throw 'прогон обычного пользователя: FAIL (см. строки выше)'
}
