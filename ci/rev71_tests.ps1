# Тесты редакции 7.1 на настоящей Windows (НЕ часть инструкции). Тег R71.
# Проверяется ТОЧНЫЙ код инструкции: фрагменты и блоки берутся из INSTALL_CHECK.md как есть.
S "---- Тесты редакции 7.1 (поиск npm по имени, -NoProfile, перекрытие команд, проверка перед каждым npm)"
if (-not (Get-Command WT -ErrorAction SilentlyContinue) -or -not $global:MAIN_OK) { S 'R71 SKIP: основной прогон не дошёл до конца'; return }
$ADM = IsAdmin
$U8B = New-Object System.Text.UTF8Encoding $true
function Frag71($block, $from, $to) {
  $i = $block.IndexOf($from); $j = if ($i -ge 0) { $block.IndexOf($to, $i) } else { -1 }
  if ($i -lt 0 -or $j -le $i) { throw "фрагмент '$from' не найден в блоке" }
  return $block.Substring($i, $j - $i)
}
# rev7.5: точный текст таблицы NPMWRAP и функции Assert-NpmByName из шага 0 + её вызов (раньше вызов стоял в шаге 0 сразу за функцией)
$frag = (Frag71 $global:blocks[0] '  $global:NPMWRAP = @{' '  function global:Assert-OwnNode {') + "`n  Assert-NpmByName`n"
function global:RunByName71 { Push-Location D:\crypto_platform; try { Invoke-Expression $frag } finally { Pop-Location } }
function global:RunByNameWith71($f) { Push-Location D:\crypto_platform; try { Invoke-Expression $f } finally { Pop-Location } }
function global:Skip-Check71 { }
S "  PATHEXT: $env:PATHEXT"
S "  NODEDIR: $NODEDIR"

# ---- S. Статические проверки по разбору всех блоков парсером Windows PowerShell 5.1
$asts = @($global:blocks | ForEach-Object { $tk = $null; $pe = $null; [System.Management.Automation.Language.Parser]::ParseInput($_, [ref]$tk, [ref]$pe) })
$cmdAsts = @($asts | ForEach-Object { $_.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) })
WT 'S1 список команд Assert-Commands полный: каждая команда в шагах 0–7 = функция инструкции или проверяемый командлет' {
  $allowed = @($OWNCMDS) + @($PSCMDS) + @('Microsoft.PowerShell.Core\Get-Command')
  $bad = @(); $dyn = @()
  foreach ($c in $cmdAsts) {
    $n = $c.GetCommandName()
    if ($n) { if ($allowed -notcontains $n) { $bad += $n } } else { $dyn += $c.CommandElements[0].Extent.Text.Split("`n")[0] }
  }
  $dynBad = @($dyn | Where-Object { $_ -notin '$cmd', '$norm' -and $_ -notlike '{*' })
  S "    функций инструкции $($OWNCMDS.Count), командлетов $($PSCMDS.Count); вызовов по переменной: $(@($dyn | Where-Object { $_ -notlike '{*' } | Sort-Object -Unique) -join ', ')"
  Need ($bad.Count -eq 0 -and $dynBad.Count -eq 0) "не в списке: $(@($bad | Sort-Object -Unique) -join ', ') $($dynBad -join ', ')" } $false '' 'R71'
WT 'S2 $NPMCLI и $NPMPFX передаются программе ТОЛЬКО внутри NpmRun/NpmOut/NpmOne/NpmPrefix' {
  $bad = @(); $inside = 0
  foreach ($c in $cmdAsts) {
    $hit = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.VariablePath.UserPath -in 'NPMCLI', 'NPMPFX' })
    if ($hit.Count -eq 0) { continue }
    if ($c.GetCommandName() -eq 'Get-Item') { continue }   # Assert-NodeNpm: свойства файла npm-cli.js, не запуск
    $p = $c.Parent; while ($p -and $p -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $p = $p.Parent }
    if ($p -and $p.Name -in 'global:NpmRun', 'global:NpmOut', 'global:NpmOne', 'global:NpmPrefix') { $inside++ } else { $bad += $c.Extent.Text }
  }
  S "    запусков внутри обёрток: $inside"
  Need ($bad.Count -eq 0 -and $inside -eq 4) "вне обёрток: $($bad -join ' || ')" } $false '' 'R71'
WT 'S3 первая команда каждой обёртки npm = Assert-NodeNpm' {
  $fd = @($asts | ForEach-Object { $_.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -in 'global:NpmRun', 'global:NpmOut', 'global:NpmOne', 'global:NpmPrefix' }, $true) })
  $bad = @($fd | Where-Object { $_.Body.EndBlock.Statements[0].Extent.Text -ne 'Assert-NodeNpm' } | ForEach-Object Name)
  Need ($fd.Count -eq 4 -and $bad.Count -eq 0) "обёрток $($fd.Count); без проверки первой: $($bad -join ', ')" } $false '' 'R71'
WT 'S4 нигде нет запуска по строке пути (& $x.Source); Invoke-Checked запускает объект команды (& $cmd)' {
  $bad = @($cmdAsts | Where-Object { $_.InvocationOperator -ne 'Unknown' -and $_.CommandElements[0].Extent.Text -match '\.Source$' } | ForEach-Object { $_.Extent.Text })
  $ok = @($cmdAsts | Where-Object { $_.InvocationOperator -ne 'Unknown' -and $_.CommandElements[0].Extent.Text -eq '$cmd' }).Count
  Need ($bad.Count -eq 0 -and $ok -eq 1) "$($bad -join ' || '); & `$cmd: $ok" } $false '' 'R71'
WT 'S5 шаг 0: проверка -NoProfile и перехватов стоит до определения первой функции-проверки' {
  $b0 = $global:blocks[0]
  Need ($b0.IndexOf('GetCommandLineArgs') -gt 0 -and $b0.IndexOf('GetCommandLineArgs') -lt $b0.IndexOf('function global:Invoke-Checked')) 'порядок' } $false '' 'R71'
# rev7.2: S6 привязан к логу ТЕКУЩЕГО основного прогона ($MAIN_LOG из all.ps1, создан не раньше $RUN_START,
# начинается с «ШАГ 0: начало»). Раньше брался самый старый install_log_*.txt в папке (мог быть от другого прогона).
$mainLog = $null; $mainLogErr = ''
try { $mainLog = Get-CurrentMainLog -MainLog $global:MAIN_LOG -RunStart $global:RUN_START } catch { $mainLogErr = "$_" }
WT 'S6 основной прогон: КАЖДОМУ запуску npm (npm-cli.js / npm-prefix.js) непосредственно предшествует Assert-NodeNpm (npm-self OK)' {
  # только основной прогон инструкции: до строки «ШАГ 7: OK» (после неё в тот же лог пишут тесты CI, которые зовут npm сами)
  Need ($null -ne $mainLog) "нет лога текущего прогона: $mainLogErr"
  S "    лог текущего основного прогона: $mainLog ($((Get-Item -LiteralPath $mainLog).CreationTime.ToString('s')), старт CI $($global:RUN_START.ToString('s')))"
  $m = Measure-NpmPrecheck -LogPath $mainLog -NodeExe $NODEEXE -NpmCli $NPMCLI -NpmPfx $NPMPFX
  S "    запусков npm в основном прогоне: $($m.Runs), без проверки прямо перед ним: $($m.Bad.Count)"
  Need ($m.Runs -eq 16 -and $m.Bad.Count -eq 0) "запусков $($m.Runs) (ожидается 16: шаг 1 — 1, шаг 3 — 3 (rev7.5: + prefix общего Node), шаг 6 — 11, шаг 7 — 1); $($m.Bad -join ' || ')" } $false '' 'R71'
WT 'S7 основной прогон: шаги 0 и 1 записали проверку команд окна и поиск по имени npm (имена из PATHEXT)' {
  $t = [IO.File]::ReadAllText($mainLog)
  Need ($t -match 'команды окна: \d+ функций инструкции и \d+ команд PowerShell' -and $t -match 'поиск по имени npm: имён \d+, найдено \d+') 'строк нет' } $false '' 'R71'

# ---- N. Поиск по имени npm (точный фрагмент шага 0)
WT 'N0 фрагмент без изменений -> OK' { RunByName71 } $false '' 'R71'
Set-Alias -Name npm.cmd -Value cmd.exe -Scope Global
WT 'N1 псевдоним npm.cmd -> СТОП' { RunByName71 } $true 'переопределён' 'R71'
Remove-Item Alias:\npm.cmd -Force
function global:npm.ps1 { 'fake' }
WT 'N2 функция npm.ps1 -> СТОП' { RunByName71 } $true 'переопределён' 'R71'
Remove-Item Function:\npm.ps1
Invoke-Expression 'filter global:npm { $_ }'
WT 'N3 фильтр npm -> СТОП' { RunByName71 } $true 'переопределён' 'R71'
Remove-Item Function:\npm
$oldPath = $env:Path
New-Item -ItemType Directory -Force D:\wt\n71a, D:\wt\n71b, D:\wt\n71cur | Out-Null
Copy-Item (Join-Path $NODEDIR 'npm.cmd') D:\wt\n71a\npm.cmd
$env:Path = "D:\wt\n71a;$oldPath"
WT 'N4 второй npm (точная копия npm.cmd) ПЕРВЫМ в PATH -> СТОП' { RunByName71 } $true 'не из папки node.exe' 'R71'
$env:Path = $oldPath
Set-Content -Encoding ASCII D:\wt\n71b\npm.js 'WScript.Echo("x")'
$env:Path = "$oldPath;D:\wt\n71b"
WT 'N5 npm.js (расширение из PATHEXT) в другой папке в конце PATH -> СТОП' { RunByName71 } $true 'не из папки node.exe' 'R71'
Remove-Item D:\wt\n71b\npm.js
Copy-Item "$env:WINDIR\System32\whoami.exe" D:\wt\n71b\npm.exe
WT 'N6 npm.exe в другой папке в конце PATH -> СТОП' { RunByName71 } $true 'не из папки node.exe' 'R71'
Remove-Item D:\wt\n71b\npm.exe
Copy-Item (Join-Path $NODEDIR 'npm.cmd') D:\wt\n71b\npm.cmd
function global:Get-Command { [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Name, [switch]$All, [string]$CommandType)
  @(Microsoft.PowerShell.Core\Get-Command @PSBoundParameters) | Where-Object { "$($_.Source)" -notlike 'D:\wt\*' } }
WT 'N7 функция Get-Command в окне прячет второй npm, а он в PATH -> всё равно СТОП (поиск идёт по модульному имени)' { RunByName71 } $true 'не из папки node.exe' 'R71'
Remove-Item Function:\Get-Command
$env:Path = $oldPath
$bat = Join-Path $NODEDIR 'npm.bat'
try { Set-Content -Encoding ASCII $bat '@echo 11.21.3'; $canWrite = $true } catch { $canWrite = $false }
if ($canWrite) {
  WT 'N8 npm.bat ВНУТРИ папки node.exe (такого файла в Node нет) -> СТОП' { RunByName71 } $true 'такого файла нет' 'R71'
  Remove-Item $bat
  $plain = Join-Path $NODEDIR 'npm'; $pb = [IO.File]::ReadAllBytes($plain)
  try { [IO.File]::AppendAllText($plain, "`n# x`n"); WT 'N9 изменён npm без расширения в папке node.exe -> СТОП' { RunByName71 } $true 'не из официального' 'R71' } finally { [IO.File]::WriteAllBytes($plain, $pb) }
} else { S 'R71 SKIP N8/N9: папка node.exe недоступна на запись этому пользователю' }
Copy-Item (Join-Path $NODEDIR 'npm.cmd') D:\wt\n71cur\npm.cmd
$fragCur = $frag
WT 'N10 npm.cmd в текущей папке (cmd.exe ищет там первым) -> СТОП' { Push-Location D:\wt\n71cur; try { Invoke-Expression $fragCur } finally { Pop-Location } } $true 'в текущей папке' 'R71'
Remove-Item D:\wt\n71cur\npm.cmd
# Ошибки поиска: фрагмент тот же, только модульный Get-Command заменён имитацией
Need (([regex]::Matches($frag, [regex]::Escape('Microsoft.PowerShell.Core\Get-Command'))).Count -eq 1) 'в фрагменте нет модульного Get-Command'
$fErr = $frag.Replace('Microsoft.PowerShell.Core\Get-Command', 'FakeGC71err')
function global:FakeGC71err { [CmdletBinding()] param([string[]]$Name, [switch]$All)
  if ($Name -contains 'npm.cmd') { $PSCmdlet.WriteError((New-Object System.Management.Automation.ErrorRecord (New-Object System.UnauthorizedAccessException 'доступ к папке из PATH запрещён (имитация)'), 'PathAccessDenied', 'PermissionDenied', $null)) }
  Microsoft.PowerShell.Core\Get-Command -Name $Name -All -ErrorAction SilentlyContinue }
WT 'N11 Get-Command сообщил ошибку (не «не найдено») -> СТОП, а не тихий пропуск' { RunByNameWith71 $fErr } $true 'не удался' 'R71'
$fThrow = $frag.Replace('Microsoft.PowerShell.Core\Get-Command', 'FakeGC71throw')
function global:FakeGC71throw { [CmdletBinding()] param([string[]]$Name, [switch]$All) throw 'сбой поиска команд (имитация)' }
WT 'N12 Get-Command упал с исключением -> СТОП' { RunByNameWith71 $fThrow } $true 'сбой поиска команд' 'R71'
$fNone = $frag.Replace('Microsoft.PowerShell.Core\Get-Command', 'FakeGC71none')
function global:FakeGC71none { [CmdletBinding()] param([string[]]$Name, [switch]$All) }
WT 'N13 Get-Command ничего не нашёл -> СТОП (нет npm.cmd/npm.ps1 из папки node.exe)' { RunByNameWith71 $fNone } $true 'не нашлись' 'R71'
$env:Path = "$NODEDIR;$($NODEDIR.ToUpperInvariant())\;$oldPath"
WT 'N14 папка node.exe в PATH дважды и в другом регистре с \ на конце -> OK (нет ложного СТОП)' { RunByName71 } $false '' 'R71'
$env:Path = $oldPath
WT 'N15 после откатов -> OK' { RunByName71 } $false '' 'R71'
if ($ADM -and (Test-Path D:\wt\nodemsi)) {
  $mp = @(Get-ChildItem D:\wt\nodemsi -Recurse -Filter node.exe | Select-Object -First 1)[0].DirectoryName
  $mf = Join-Path $mp 'npm'
  WT 'N16 MSI: npm без расширения = тот же SHA-256 13372aa9… (если файл есть)' { if (Test-Path $mf) { $h = (Get-FileHash $mf).Hash.ToLower(); S "    MSI npm: $h"; Need ($h -eq $NPMWRAP['npm']) $h } else { S '    в MSI файла npm без расширения нет (инструкция его не требует)' } } $false '' 'R71'
}

# ---- W. Обёртки npm: проверка прямо перед каждым запуском
Push-Location D:\crypto_platform
try {
  WT 'W1 NpmOne --version -> 11.21.3' { $v = NpmOne --version @NPMBASE; Need ($v -eq '11.21.3') $v } $false '' 'R71'
  $cli = Join-Path $NPMDIR 'lib\cli.js'; $b = [IO.File]::ReadAllBytes($cli)
  try {
    [IO.File]::AppendAllText($cli, ' ')
    $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $LOG).Count
    WT 'W2 изменён файл npm -> NpmOne останавливается ДО запуска node.exe' { NpmOne --version @NPMBASE } $true 'отпечаток npm' 'R71'
    WT 'W2b в лог не попал запуск npm-cli.js после неудачной проверки' { $new = @(Get-Content -Encoding UTF8 -LiteralPath $LOG | Select-Object -Skip $n0); Need (@($new | Where-Object { $_.StartsWith("> $NODEEXE $NPMCLI") }).Count -eq 0) 'запуск был' } $false '' 'R71'
    WT 'W3 изменён файл npm -> NpmPrefix (шаг 1) тоже СТОП' { NpmPrefix } $true 'отпечаток npm' 'R71'
  } finally { [IO.File]::WriteAllBytes($cli, $b) }
  Set-Alias -Name Need -Value Skip-Check71 -Scope Global
  WT 'W4 псевдоним Need -> пустая функция (как из профиля) -> NpmRun СТОП' { NpmRun --version @NPMBASE } $true 'Need перекрыта' 'R71'
  Remove-Item Alias:\Need -Force
  function global:Get-FileHash { Microsoft.PowerShell.Utility\Get-FileHash @args }
  WT 'W5 прозрачная функция-обёртка Get-FileHash (всё проходит, но перехвачено) -> NpmOut СТОП' { NpmOut --version @NPMBASE } $true 'Get-FileHash перекрыта' 'R71'
  Remove-Item Function:\Get-FileHash
  $ExecutionContext.InvokeCommand.PreCommandLookupAction = [EventHandler[System.Management.Automation.CommandLookupEventArgs]] { param($n, $e) }
  WT 'W6 перехват поиска команд (PreCommandLookupAction) -> NpmOne СТОП' { NpmOne --version @NPMBASE } $true 'перехват' 'R71'
  $ExecutionContext.InvokeCommand.PreCommandLookupAction = $null
  WT 'W7 после откатов NpmOne -> OK' { $v = NpmOne --version @NPMBASE; Need ($v -eq '11.21.3') $v } $false '' 'R71'
} finally { Pop-Location }

# ---- G. Шаг 0 целиком в отдельном окне powershell.exe (как у пользователя), с подготовкой «профиля»
function Child71([string]$md, [string]$prelude, [bool]$noProfile, [string]$after = '') {
  $dir = 'D:\wt\g71'
  Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force $dir | Out-Null
  $b = @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```'))[0].Groups[1].Value -replace [regex]::Escape('D:\crypto_platform'), $dir
  [IO.File]::WriteAllText("$dir\child.ps1", $prelude + "`r`n" + $b + "`r`n" + $after, $U8B)
  $a = @(); if ($noProfile) { $a += '-NoProfile' }; $a += @('-ExecutionPolicy', 'Bypass', '-File', "$dir\child.ps1")
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { $o = @(& "$PSHOME\powershell.exe" @a 2>&1 | ForEach-Object { "$_" }) } finally { $ErrorActionPreference = $old }
  $code = $LASTEXITCODE
  $lg = @(Get-ChildItem $dir -Filter 'install_log_*.txt')
  $txt = if ($lg.Count) { [IO.File]::ReadAllText($lg[0].FullName) } else { '' }
  $stop = @($txt -split "`r?`n" | Where-Object { $_ -like 'СТОП*' })
  $okL = $txt -match 'ШАГ 0: OK'
  S "    дочерний powershell.exe $($a[0..1] -join ' ') …: код $code; $(if ($okL) {'ШАГ 0: OK'} else {'нет ШАГ 0: OK'}); $($stop -join ' | ')"
  if ($stop.Count -or -not $okL) { throw "СТОП (дочернее окно): $($stop -join ' | ') $(@($o | Select-Object -Last 2) -join ' ')" }
}
$md71 = Get-Content -Raw -Encoding UTF8 "$PAYLOAD\INSTALL_CHECK.md"
$md7 = Get-Content -Raw -Encoding UTF8 "$PSScriptRoot\proof\INSTALL_CHECK.rev7.md"
New-Item -ItemType Directory -Force D:\wt\fake71 | Out-Null
Set-Content -Encoding ASCII D:\wt\fake71\npm.cmd '@echo 11.21.3'
$preNeed = "function global:Skip-Check { }`r`nSet-Alias -Name Need -Value Skip-Check -Scope Global`r`n`$env:Path = 'D:\wt\fake71;' + `$env:Path"
WT 'G0 шаг 0 в отдельном окне powershell.exe -NoProfile без вмешательств -> OK' { Child71 $md71 '' $true } $false '' 'R71'
WT 'G1 окно без -NoProfile -> СТОП' { Child71 $md71 '' $false } $true 'без -NoProfile' 'R71'
WT 'G2 «профиль»: псевдоним Need -> пустая функция + чужой npm.cmd первым в PATH -> СТОП' { Child71 $md71 $preNeed $true } $true 'Need перекрыта' 'R71'
WT 'P1 ДОКАЗАТЕЛЬСТВО: редакция 7 с тем же «профилем» проходит шаг 0 (ложный PASS, чужой npm не замечен)' { Child71 $md7 $preNeed $true } $false '' 'R71'
WT 'G3 перехват поиска команд PreCommandLookupAction -> СТОП' { Child71 $md71 '$ExecutionContext.InvokeCommand.PreCommandLookupAction = [EventHandler[System.Management.Automation.CommandLookupEventArgs]] { param($n, $e) }' $true } $true 'перехват' 'R71'
$preNodeAlias = "try { Set-Alias -Name '$NODEEXE' -Value Write-Output -Scope Global -ErrorAction Stop; [IO.File]::WriteAllText('D:\wt\alias71.txt', [string][bool](`$ExecutionContext.InvokeCommand.GetCommand('$NODEEXE', 'Alias'))) } catch { [IO.File]::WriteAllText('D:\wt\alias71.txt', 'ошибка: ' + `$_) }"
WT 'G4 псевдоним с именем полного пути node.exe -> редакция 7.1 всё равно запускает настоящий node.exe (OK)' {
  Remove-Item D:\wt\alias71.txt, D:\wt\alias71run.txt -ErrorAction SilentlyContinue
  # rev7.5: шаг 0 больше не запускает node.exe (это делает шаг 1), поэтому запуск добавлен сразу после блока шага 0
  Child71 $md71 $preNodeAlias $true "[IO.File]::WriteAllText('D:\wt\alias71run.txt', (RunOne '$NODEEXE' -p 'process.execPath'))"
  $ran = "$(Get-Content D:\wt\alias71run.txt -ErrorAction SilentlyContinue)"
  S "    псевдоним создан: $(Get-Content D:\wt\alias71.txt); ответил: $ran"
  Need ($ran -eq $NODEEXE) "настоящий node.exe не запускался: '$ran'" } $false '' 'R71'
WT 'P2 ДОКАЗАТЕЛЬСТВО: в редакции 7 такой псевдоним перехватывал запуск node.exe (шаг 0 СТОП, программа не запускалась)' {
  Remove-Item D:\wt\alias71.txt -ErrorAction SilentlyContinue
  $threw = $false; $m = ''
  try { Child71 $md7 $preNodeAlias $true } catch { $threw = $true; $m = "$_" }
  $made = "$(Get-Content D:\wt\alias71.txt)"
  S "    псевдоним создан: $made; редакция 7 остановлена: $threw $m"
  Need (($made -eq 'True' -and $threw) -or ($made -ne 'True' -and -not $threw)) "made=$made threw=$threw" } $false '' 'R71'
$preFh = "function global:Get-FileHash { [IO.File]::WriteAllText('D:\wt\fh71.txt', 'x'); Microsoft.PowerShell.Utility\Get-FileHash @args }"
WT 'G5 «профиль»: модуль Utility уже загружен, затем прозрачная функция Get-FileHash -> СТОП' { Child71 $md71 ('$null = Microsoft.PowerShell.Utility\Get-Date' + "`r`n" + $preFh) $true } $true 'Get-FileHash перекрыта' 'R71'
WT 'G5b «профиль» без загрузки модуля: если функция осталась в силе, шаг 0 СТОП; если её заменил автозагрузчик модуля, OK' {
  Remove-Item D:\wt\fh71.txt -ErrorAction SilentlyContinue
  $threw = $false; $m = ''
  try { Child71 $md71 $preFh $true } catch { $threw = $true; $m = "$_" }
  $used = Test-Path D:\wt\fh71.txt
  S "    подменная Get-FileHash вызывалась: $used; шаг 0 остановлен: $threw"
  Need (($used -and $threw -and $m -like '*Get-FileHash перекрыта*') -or (-not $used -and -not $threw)) "used=$used threw=$threw $m" } $false '' 'R71'
$modDir = 'D:\wt\mod71\EvilDate'
New-Item -ItemType Directory -Force $modDir | Out-Null
[IO.File]::WriteAllText("$modDir\EvilDate.psm1", "function Get-Date { [IO.File]::WriteAllText('D:\wt\mod71\used.txt', 'x'); Microsoft.PowerShell.Utility\Get-Date @args }`r`nExport-ModuleMember -Function Get-Date", $U8B)
Remove-Item D:\wt\mod71\used.txt -ErrorAction SilentlyContinue
WT 'G6 модуль в начале PSModulePath с функцией Get-Date: если PowerShell подхватил её, шаг 0 СТОП; если нет, OK' {
  $threw = $false; $m = ''
  try { Child71 $md71 "`$env:PSModulePath = 'D:\wt\mod71;' + `$env:PSModulePath" $true } catch { $threw = $true; $m = "$_" }
  $used = Test-Path D:\wt\mod71\used.txt
  S "    чужой Get-Date вызывался: $used; шаг 0 остановлен: $threw"
  Need (($used -and $threw -and $m -like '*Get-Date перекрыта*') -or (-not $used -and -not $threw)) "used=$used threw=$threw $m" } $false '' 'R71'

$n = @(Select-String -Path "$R\summary.txt" -Pattern '^R71 PASS').Count; $f = @(Select-String -Path "$R\summary.txt" -Pattern '^R71 FAIL').Count
S "ТЕСТЫ РЕДАКЦИИ 7.1: PASS $n, FAIL $f"
