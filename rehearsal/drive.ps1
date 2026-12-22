# РЕПЕТИЦИЯ установки (22.12): шаги 0–7 INSTALL_CHECK.md 7.6 в ЖИВОМ окне «powershell.exe -NoProfile», строка за строкой,
# как это будет делать человек. В задании CI этот файл подменяет ci/all.ps1. НЕ часть инструкции, на ПК не попадает.
param([string]$Results = 'C:\wt_results', [switch]$NonAdmin)
$ErrorActionPreference = 'Stop'
$global:R = $Results
New-Item -ItemType Directory -Force $R | Out-Null
. "$PSScriptRoot\common.ps1"
$fail = 0
function Bad($m) { S "REH FAIL | $m"; $script:fail++ }
S "РЕПЕТИЦИЯ: PowerShell $($PSVersionTable.PSVersion); $(whoami); администратор: $(IsAdmin)"
Use-SingleNode
$shared = Tree-Digest $SHARED_CI
# всё, на чём 22.12 остановилась 7.5 на ПК (папки остатков Python 3.14.6 создал администратор VM в nonadmin_setup.ps1)
Set-PcQuirksUser
$q0 = Get-PcQuirks; foreach ($x in $q0) { S "  особенность ПК: $x" }
$py0 = @(& py.exe -0p 2>&1 | ForEach-Object { "$_" }) -join ' ; '
$sys0 = Sys-State
# текст шагов на диске = блоки инструкции байт в байт
$md = [IO.File]::ReadAllText((Resolve-Path "$PSScriptRoot\..\payload\INSTALL_CHECK.md").Path)
$bl = @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value })
for ($i = 0; $i -lt 8; $i++) { if ([IO.File]::ReadAllText("D:\crypto_steps\$i.txt") -cne $bl[$i]) { Bad "D:\crypto_steps\$i.txt отличается от блока $i инструкции" } }
if ($bl.Count -ne 8) { Bad "блоков $($bl.Count)" }
Add-Type -TypeDefinition ([IO.File]::ReadAllText("$PSScriptRoot\coninput.cs")) -OutputAssembly "$R\coninput.exe" -OutputType ConsoleApplication
function Con([string]$mode, [string]$file) {
  $e = "$R\coninput_err.txt"; if (Test-Path $e) { Remove-Item $e }
  $q = Start-Process "$R\coninput.exe" -ArgumentList "$($win.Id) $mode `"$file`" `"$e`"" -PassThru -Wait -WindowStyle Hidden
  if (Test-Path $e) { throw "coninput ${mode}: $([IO.File]::ReadAllText($e))" }
}
function Screen([string]$name) { Con 'screen' "$R\$name"; return @([IO.File]::ReadAllLines("$R\$name")) }
function AtPrompt { $l = @(Screen 'screen_now.txt' | Where-Object { $_.Trim() }); return ($l.Count -gt 0 -and $l[-1] -match '^PS [A-Z]:\\.*>\s*$') }
# Как Win+R -> powershell.exe -NoProfile: новое окно консоли, начальная папка = профиль пользователя
function Open-Window([string]$shot) {
  $script:win = Start-Process powershell.exe -ArgumentList '-NoProfile' -WorkingDirectory $env:USERPROFILE -PassThru
  Start-Sleep 3
  $t = Get-Date; while (-not (AtPrompt)) { Start-Sleep 1; if (((Get-Date) - $t).TotalSeconds -gt 90) { Bad 'окно не дошло до приглашения'; break } }
  Copy-Item "$R\screen_now.txt" "$R\$shot"
  S "окно: PID $($win.Id); $((Get-CimInstance Win32_Process -Filter "ProcessId=$($win.Id)").CommandLine)"
}
function Send([string]$line) { [IO.File]::WriteAllText("$R\line.txt", $line); Con 'send' "$R\line.txt"; Start-Sleep 2 }
function LastLog {
  $log = Get-ChildItem D:\crypto_platform\install_log_*.txt -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
  if (-not $log) { return '' }
  $fs = [IO.File]::Open($log.FullName, 'Open', 'Read', 'ReadWrite'); try { return (New-Object IO.StreamReader($fs, $U8)).ReadToEnd() } finally { $fs.Dispose() }
}
# Одно окно, никаких дополнительных строк: только восемь строк шагов
Open-Window 'screen_start.txt'
for ($i = 0; $i -lt 8 -and $fail -eq 0; $i++) {
  $line = "iex ([IO.File]::ReadAllText('D:\crypto_steps\$i.txt'))"
  $t0 = Get-Date; Send $line
  if ($i -eq 0) { Start-Sleep 2 }
  $state = ''
  while (-not $state) {
    Start-Sleep 2
    $txt = LastLog
    if ($win.HasExited) { $state = 'ОКНО ЗАКРЫЛОСЬ' }
    elseif ($txt -match '(?m)^СТОП.*$') { $state = $Matches[0] }
    elseif ($txt.Contains("ШАГ ${i}: OK") -and (AtPrompt)) { $state = 'OK' }
    elseif (((Get-Date) - $t0).TotalMinutes -gt 15) { $state = 'ВРЕМЯ ВЫШЛО' }
    elseif (((Get-Date) - $t0).TotalSeconds -gt 30 -and (AtPrompt) -and -not $txt.Contains("ШАГ ${i}: OK")) { $state = 'приглашение вернулось без «OK»' }
  }
  if (-not $win.HasExited) { $null = Screen "screen_step$i.txt" }
  S ("шаг {0}: {1}; {2:n0} с; строка: {3}" -f $i, $state, ((Get-Date) - $t0).TotalSeconds, $line)
  if ($state -ne 'OK') { Bad "шаг ${i}: $state" }
}
Copy-Item D:\crypto_platform\install_log_*.txt, D:\crypto_platform\*.log -Destination $R -ErrorAction SilentlyContinue
if ((Tree-Digest $SHARED_CI) -ne $shared) { Bad 'общий Node изменился' } else { S "общий Node не изменился: $shared" }
$q1 = Get-PcQuirks; $d = @(Compare-Object $q0 $q1 -CaseSensitive); if ($d.Count) { Bad "особенности ПК изменились: $(@($d | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' || ')" } else { S 'остатки Python 3.14.6, запись Roblox и закрытая папка те же' }
$py1 = @(& py.exe -0p 2>&1 | ForEach-Object { "$_" }) -join ' ; '; if ($py1 -cne $py0) { Bad "py -0p был [$py0], стал [$py1]" } else { S "py -0p тот же: $py1" }
$d = @(Compare-Object $sys0 (Sys-State) -CaseSensitive); foreach ($z in $d) { S "  система: $($z.SideIndicator) $($z.InputObject)" }; if ($d.Count) { Bad 'системные настройки изменились' } else { S 'PATH, реестр, список программ, сертификаты те же' }
$n = @([IO.Directory]::GetFiles('D:\crypto_platform\python-3.14.11', '*', 'AllDirectories')).Count; if ($n -ne 1413) { Bad "в своей копии Python файлов $n" } else { S 'своя копия Python: ровно 1413 файлов' }
if (-not $win.HasExited) { Stop-Process -Id $win.Id -Force }
S "ИТОГ CI: $(if ($fail) { 'FAIL' } else { 'OK' }) (репетиция, 8 шагов в живом окне)"
exit $(if ($fail) { 1 } else { 0 })
