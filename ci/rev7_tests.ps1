# Тесты редакции 7 на настоящей Windows (НЕ часть инструкции). Тег R7.
# Проверяется ТОЧНЫЙ код инструкции: фрагменты вырезаются из блоков INSTALL_CHECK.md и выполняются как есть.
S "---- Тесты редакции 7"
if (-not (Get-Command WT -ErrorAction SilentlyContinue) -or -not $global:MAIN_OK) { S 'R7 SKIP: основной прогон не дошёл до конца'; return }
$VL = 'D:\crypto_platform\verify_locks.py'
$ADM = IsAdmin
function Frag($block, $from, $to) {
  $i = $block.IndexOf($from); $j = if ($i -ge 0) { $block.IndexOf($to, $i) } else { -1 }
  if ($i -lt 0 -or $j -le $i) { throw "фрагмент '$from' не найден в блоке" }
  return $block.Substring($i, $j - $i)
}
$fragPfx = Frag $global:blocks[1] '  $pfx = @(' '  Unlock-Inputs'   # rev7.4.1: тот же фрагмент (проверка prefix); конец перед Unlock-Inputs, т.к. вне шага файлы не закреплены
S "  проверка своей копии Node: функция Assert-OwnNode из шага 0 как есть (rev7.5: её вызывает шаг 1); фрагмент шага 1 (prefix): $(@($fragPfx -split "`n").Count) строк"
function RunWrap { Assert-OwnNode }   # rev7.5: та же проверка обёрток и имени npm, но в функции (раньше фрагмент шага 0)
function RunPfx { Push-Location D:\crypto_platform; try { Invoke-Expression $fragPfx } finally { Pop-Location } }
function Bytes($p) { [IO.File]::ReadAllBytes($p) }
function Restore($p, $b) { [IO.File]::WriteAllBytes($p, $b) }

# ---- A. npm.cmd / npm.ps1 / всё, что находится по имени npm (rev7.5: Assert-OwnNode, шаг 1)
$NCMD = Join-Path $NODEDIR 'npm.cmd'; $NPS1 = Join-Path $NODEDIR 'npm.ps1'
S "  npm.cmd на VM: $NCMD SHA-256 $((Get-FileHash $NCMD).Hash.ToLower())"
S "  npm.ps1 на VM: $NPS1 SHA-256 $((Get-FileHash $NPS1).Hash.ToLower())"
WT 'A1 шаг 1: npm.cmd и npm.ps1 официальные, по имени npm только папка node.exe -> OK' { RunWrap } $false '' 'R7'
$b = Bytes $NCMD
try {
  [IO.File]::AppendAllText($NCMD, "`r`nrem x`r`n")
  WT 'A2 шаг 1: в npm.cmd дописана строка -> СТОП' { RunWrap } $true 'не из официального' 'R7'
} finally { Restore $NCMD $b }
$b = Bytes $NPS1
try {
  [IO.File]::AppendAllText($NPS1, "`r`n# x`r`n")
  WT 'A3 шаг 1: изменён npm.ps1 -> СТОП' { RunWrap } $true 'не из официального' 'R7'
} finally { Restore $NPS1 $b }
function global:npm { 'fake' }
WT 'A4 шаг 1: функция npm в окне (как из профиля) -> СТОП' { RunWrap } $true 'переопределён' 'R7'
Remove-Item Function:\npm
Set-Alias -Name npm -Value cmd.exe -Scope Global
WT 'A5 шаг 1: псевдоним npm -> СТОП' { RunWrap } $true 'переопределён' 'R7'
Remove-Item Alias:\npm -Force
New-Item -ItemType Directory -Force D:\wt\npm_later | Out-Null
Copy-Item $NCMD D:\wt\npm_later\npm.cmd
$oldPath = $env:Path
$env:Path = "$oldPath;D:\wt\npm_later"
WT 'A6 шаг 1: ВТОРОЙ npm.cmd (точная копия) в конце PATH -> СТОП (проверка не только первого и не только рядом с node.exe)' { RunWrap } $true 'не из папки node.exe' 'R7'
$env:Path = $oldPath
if ($ADM) {
  $b = Bytes $NCMD
  Copy-Item $NCMD D:\wt\npm_later\npm_copy.cmd
  Remove-Item $NCMD; cmd /c mklink "$NCMD" D:\wt\npm_later\npm_copy.cmd | Out-Null
  WT 'A7 шаг 1: npm.cmd = символическая ссылка на точную копию -> СТОП' { RunWrap } $true 'не обычный файл' 'R7'
  Remove-Item $NCMD; Restore $NCMD $b
} else { S 'R7 SKIP A7: символическую ссылку обычному пользователю создать нельзя' }
WT 'A8 после откатов проверка шага 1 снова OK' { RunWrap } $false '' 'R7'

# ---- B. npm.cmd выбирает чужой npm-cli.js (уязвимость редакции 6) и проверка шага 1
$EP = 'D:\wt\evilpfx'
New-Item -ItemType Directory -Force "$EP\node_modules\npm\bin" | Out-Null
$mark = "$EP\RAN.txt"
[IO.File]::WriteAllText("$EP\node_modules\npm\bin\npm-cli.js", "require('fs').writeFileSync(String.raw``$mark``, process.argv.join(' '));console.log('11.21.3')`n")
Remove-Item $mark -ErrorAction SilentlyContinue
$env:npm_config_prefix = $EP
$o = @(& $NCMD --version 2>&1) -join ' '
$ran = Test-Path $mark
WT 'B0 воспроизведение: npm.cmd при npm_config_prefix запускает ЧУЖОЙ npm-cli.js (редакция 6 запускала npm.cmd)' { S "    вывод: $o; чужой npm-cli.js отработал: $ran"; Need $ran 'не воспроизвелось' } $false '' 'R7'
Remove-Item $mark -ErrorAction SilentlyContinue
$o2 = @(& $NODEEXE $NPMCLI --version 2>&1) -join ' '
WT 'B0b то же окружение, запуск как в редакции 7 (node.exe + npm-cli.js) -> чужой npm не запускается' { S "    вывод: $o2"; Need (-not (Test-Path $mark) -and $o2 -eq '11.21.3') "запустился чужой или версия '$o2'" } $false '' 'R7'
Remove-Item Env:npm_config_prefix
$saveEnv = $global:NPM_ENV_PFX
$global:NPM_ENV_PFX = @($EP)
WT 'B1 шаг 1: prefix из переменной npm_config_prefix ведёт к другому npm -> СТОП' { RunPfx } $true 'запустил бы другой npm' 'R7'
$global:NPM_ENV_PFX = $saveEnv
$un = "$env:USERPROFILE\.npmrc"; $unOld = if (Test-Path $un) { Bytes $un } else { $null }
try {
  [IO.File]::AppendAllText($un, "`r`nprefix=$EP`r`n")
  WT 'B2 шаг 1: prefix из %USERPROFILE%\.npmrc ведёт к другому npm -> СТОП' { RunPfx } $true 'запустил бы другой npm' 'R7'
} finally { if ($null -ne $unOld) { Restore $un $unOld } else { Remove-Item $un } }
WT 'B3 шаг 1 без подмены -> OK (prefix = папка node.exe или без npm)' { RunPfx } $false '' 'R7'
$mainLog = @(Get-ChildItem D:\crypto_platform\install_log_*.txt | Sort-Object LastWriteTime)[0].FullName   # лог основного прогона (тесты сбоев шага 0 меняют $global:LOG)
$lg = Get-Content -Encoding UTF8 -LiteralPath $mainLog
WT 'B4 основной прогон: шаг 1 записал prefix-ы, включая prefix из враждебной переменной окна' {
  $l = @($lg | Where-Object { $_ -like '*prefix npm: *' }); foreach ($x in $l) { S "    $($x.Trim())" }
  Need ($l.Count -ge 2 -and ($l -join ' ') -like '*C:\evil_npm_prefix*') "строк $($l.Count)" } $false '' 'R7'

# ---- C. Проверенный файл = запускаемый файл (Assert-NodeNpm перед каждым запуском npm)
# как в инструкции: из папки D:\crypto_platform (verify_locks.py вызывается по относительному пути)
Push-Location D:\crypto_platform
WT 'C1 Assert-NodeNpm без изменений -> OK' { Assert-NodeNpm } $false '' 'R7'
$cli = Join-Path $NPMDIR 'lib\cli.js'; $b = Bytes $cli
try { [IO.File]::AppendAllText($cli, ' '); WT 'C2 изменён байт в файле npm после шага 1 -> СТОП перед запуском' { Assert-NodeNpm } $true 'отпечаток npm' 'R7' } finally { Restore $cli $b }
$b = Bytes $NPMCLI
try { [IO.File]::AppendAllText($NPMCLI, ' '); WT 'C3 изменён сам npm-cli.js -> СТОП' { Assert-NodeNpm } $true 'отпечаток npm' 'R7' } finally { Restore $NPMCLI $b }
$b = Bytes $NODEEXE
try { $fs = [IO.File]::Open($NODEEXE, 'Append'); $fs.WriteByte(0); $fs.Close(); WT 'C4 изменён node.exe после шага 1 -> СТОП' { Assert-NodeNpm } $true 'node.exe изменился' 'R7' } finally { Restore $NODEEXE $b }
WT 'C5 после откатов Assert-NodeNpm -> OK' { Assert-NodeNpm } $false '' 'R7'
Pop-Location
WT 'C6 в инструкции нет ни одного запуска npm.cmd/npm.ps1/npm по имени' {
  $calls = @($global:blocks | ForEach-Object { [regex]::Matches($_, '(?m)^\s*.*\b(Run|RunOut|RunOne|Invoke-Checked|&)\s+(\$NPMCMD|npm(\.cmd|\.ps1)?)\b') } | ForEach-Object { $_.Value.Trim() })
  Need ($calls.Count -eq 0) ($calls -join ' || ') } $false '' 'R7'

# ---- D. verify_locks на Windows: junction, ACL, пути RECORD, npm-tree
Remove-Item -Recurse -Force D:\wt\r7 -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force D:\wt\r7\root\real\data, D:\wt\r7\outside, D:\wt\r7\snaps | Out-Null
Set-Content D:\wt\r7\root\a.txt 'a'
WT 'D1 snapshot: исключение = настоящий каталог -> OK' { Run $CHKPY -I -B $VL snapshot D:\wt\r7\snaps\1.json D:\wt\r7\root '--exclude=D:\wt\r7\root\real\data' } $false '' 'R7'
cmd /c mklink /J D:\wt\r7\root\data D:\wt\r7\outside | Out-Null
WT 'D2 snapshot: исключение = junction (os.path.isdir = True) -> СТОП' { Run $CHKPY -I -B $VL snapshot D:\wt\r7\snaps\2.json D:\wt\r7\root '--exclude=D:\wt\r7\root\data' } $true 'является ссылкой' 'R7'
cmd /c rmdir D:\wt\r7\root\data
cmd /c mklink /J D:\wt\r7\root\jp D:\wt\r7\root\real | Out-Null
WT 'D3 snapshot: исключение за junction-родителем -> СТОП' { Run $CHKPY -I -B $VL snapshot D:\wt\r7\snaps\3.json D:\wt\r7\root '--exclude=D:\wt\r7\root\jp\data' } $true 'лежит за ссылкой' 'R7'
cmd /c rmdir D:\wt\r7\root\jp

Push-Location D:\crypto_platform
try {
  $vpy = (Resolve-Path .\.venv\Scripts\python.exe).Path
  $va = @('venv-match', '.', "--req=$REQ", "--py=$PYVER", "--base=$PYTARGET")
  WT 'D4 venv-match исходный -> OK' { Run $vpy -I -B $VL @va } $false '' 'R7'
  $sp = 'D:\crypto_platform\.venv\Lib\site-packages'
  Copy-Item -Recurse "$sp\idna" D:\wt\r7\idna_copy
  Rename-Item "$sp\idna" idna_real
  cmd /c mklink /J "$sp\idna" D:\wt\r7\idna_copy | Out-Null
  WT 'D5 venv-match: каталог пакета = junction на точную копию снаружи -> СТОП' { Run $vpy -I -B $VL @va } $true 'junction' 'R7'
  cmd /c rmdir "$sp\idna"; Rename-Item "$sp\idna_real" idna
  $rec = @(Get-ChildItem "$sp\idna-*.dist-info\RECORD")[0].FullName; $rb = Bytes $rec
  Set-Content D:\wt\r7\outside\x.txt 'outside'
  foreach ($c in @(@('C:\Windows\win.ini', 'абсолютный путь'), @('C:/Windows/win.ini', 'абсолютный путь'), @('..\..\..\..\wt\r7\outside\x.txt', 'выход за пределы'),
                   @('\\localhost\C$\Windows\win.ini', 'абсолютный путь'), @('idna\core.py:evil', "':'"), @('idna\NUL', 'зарезервированное'), @('idna\core.py.', 'точка или пробел'))) {
    try {
      [IO.File]::AppendAllText($rec, "$($c[0]),sha256=AAAA,1`r`n")
      WT "D6 venv-match: строка RECORD '$($c[0])' -> СТОП" { Run $vpy -I -B $VL @va } $true $c[1] 'R7'
    } finally { Restore $rec $rb }
  }
  New-Item -ItemType Directory -Force D:\wt\r7\links | Out-Null
  cmd /c mklink /J D:\wt\r7\links\cp D:\crypto_platform | Out-Null
  $vpyj = 'D:\wt\r7\links\cp\.venv\Scripts\python.exe'
  WT 'D7 venv-match: путь к venv через junction -> СТОП' { Run $vpyj -I -B $VL venv-match D:\wt\r7\links\cp "--req=$REQ" "--py=$PYVER" "--base=$PYTARGET" } $true 'на пути к venv есть ссылка/junction' 'R7'
  cmd /c rmdir D:\wt\r7\links\cp
  WT 'D8 venv-match после откатов -> OK' { Run $vpy -I -B $VL @va } $false '' 'R7'

  # npm-self на копии npm: нечитаемый файл, нечитаемый каталог, junction
  Remove-Item -Recurse -Force D:\wt\r7\npm -ErrorAction SilentlyContinue
  Copy-Item -Recurse $NPMDIR D:\wt\r7\npm
  Remove-Item D:\wt\r7\npm\npmrc -ErrorAction SilentlyContinue
  WT 'D9 npm-self на копии npm -> OK' { Run $CHKPY -I -B $VL npm-self D:\wt\r7\npm "--expect=$NPMSELF" } $false '' 'R7'
  icacls D:\wt\r7\npm\lib\cli.js /deny "$($env:USERNAME):(R)" | Out-Null
  WT 'D10 npm-self: файл с запретом чтения (ACL deny) -> СТОП с текстом' { Run $CHKPY -I -B $VL npm-self D:\wt\r7\npm "--expect=$NPMSELF" } $true 'файл не прочитан' 'R7'
  icacls D:\wt\r7\npm\lib\cli.js /remove:d "$env:USERNAME" | Out-Null
  icacls D:\wt\r7\npm\lib\commands /deny "$($env:USERNAME):(RD)" | Out-Null
  WT 'D11 npm-self: каталог с запретом чтения списка (ACL deny) -> СТОП с текстом' { Run $CHKPY -I -B $VL npm-self D:\wt\r7\npm "--expect=$NPMSELF" } $true 'не читается' 'R7'
  icacls D:\wt\r7\npm\lib\commands /remove:d "$env:USERNAME" | Out-Null
  cmd /c mklink /J D:\wt\r7\npm\lib\jx D:\wt\r7\outside | Out-Null
  WT 'D12 npm-self: junction внутри -> СТОП' { Run $CHKPY -I -B $VL npm-self D:\wt\r7\npm "--expect=$NPMSELF" } $true 'ссылка' 'R7'
  cmd /c rmdir D:\wt\r7\npm\lib\jx
  WT 'D13 npm-self после откатов -> OK' { Run $CHKPY -I -B $VL npm-self D:\wt\r7\npm "--expect=$NPMSELF" } $false '' 'R7'

  # npm-tree: обязательная зависимость, которой нет в lock; node_modules = junction
  $nt = @('npm-tree', '.', '--os=win32', '--cpu=x64', '--node=24.24.0', '--require=@next/swc-win32-x64-msvc')
  $lb = Bytes D:\crypto_platform\package-lock.json
  try {
    $j = [IO.File]::ReadAllText('D:\crypto_platform\package-lock.json')
    $j2 = $j.Replace('"node_modules/react": {', '"node_modules/react": {' + "`n      `"dependencies`": {`"evil-missing`": `"1.0.0`"},")   # у react нет своего поля dependencies (иначе дубликат ключа)
    Need ($j2 -ne $j) 'замена не сработала'
    [IO.File]::WriteAllText('D:\crypto_platform\package-lock.json', $j2)
    WT 'D14 npm-tree: обязательная зависимость отсутствует в package-lock -> СТОП' { Run $CHKPY -I -B $VL @nt } $true 'обязательная зависимость evil-missing' 'R7'
    $j3 = $j.Replace('"node_modules/react": {', '"node_modules/react": {' + "`n      `"optionalDependencies`": {`"opt-missing`": `"1.0.0`"},")
    [IO.File]::WriteAllText('D:\crypto_platform\package-lock.json', $j3)
    WT 'D15 npm-tree: необязательная зависимость отсутствует -> OK (и перечислена)' { Run $CHKPY -I -B $VL @nt } $false 'opt-missing' 'R7'
  } finally { Restore D:\crypto_platform\package-lock.json $lb }
  WT 'D16 package-lock.json восстановлен (хеш)' { Need ((Get-FileHash package-lock.json).Hash.ToLower() -eq 'b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d') 'хеш' } $false '' 'R7'
  Rename-Item node_modules nm_real
  cmd /c mklink /J node_modules D:\crypto_platform\nm_real | Out-Null
  WT 'D17 npm-tree: сама node_modules = junction -> СТОП' { Run $CHKPY -I -B $VL @nt } $true 'ссылка' 'R7'
  cmd /c rmdir node_modules; Rename-Item nm_real node_modules
  WT 'D18 npm-tree после откатов -> OK' { Run $CHKPY -I -B $VL @nt } $false '' 'R7'
} finally { Pop-Location }

# ---- E. Ни одного traceback во всех запусках verify_locks (лог инструкции + тесты)
WT 'E1 во всех логах инструкции (основной прогон и тесты) нет Traceback: все ошибки verify_locks выданы текстом' {
  $logs = @(Get-ChildItem D:\crypto_platform, D:\wt -Recurse -File -Filter 'install_log_*.txt' -ErrorAction SilentlyContinue)
  $t = @($logs | Select-String -Pattern 'Traceback' -SimpleMatch); S "    логов проверено: $($logs.Count)"; Need ($logs.Count -ge 1 -and $t.Count -eq 0) "Traceback: $($t.Count)" } $false '' 'R7'

# ---- F. npm.cmd/npm.ps1 и файлы npm в официальном MSI (только админ-задание)
if ($ADM) {
  try {
    $msi = "$env:RUNNER_TEMP\node-v24.24.0-x64.msi"
    Invoke-WebRequest -UseBasicParsing https://nodejs.org/dist/v24.24.0/node-v24.24.0-x64.msi -OutFile $msi
    $mh = (Get-FileHash $msi).Hash.ToLower()
    WT 'F1 MSI: SHA-256 = 50f26ad6…622c6 из подписанного SHASUMS256.txt' { Need ($mh -eq '50f26ad6f4edf20c2e85800d344addc9c8173b174c2920cb926d4514282622c6') $mh } $false '' 'R7'
    Remove-Item -Recurse -Force D:\wt\nodemsi -ErrorAction SilentlyContinue
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/a `"$msi`" /qn TARGETDIR=D:\wt\nodemsi /l*v D:\wt\nodemsi.log"
    S "    msiexec /a: код $($p.ExitCode)"
    $mn = @(Get-ChildItem D:\wt\nodemsi -Recurse -Filter node.exe | Select-Object -First 1)[0].DirectoryName
    foreach ($w in @(@('npm.cmd', '21b46c69ad6e2f231f02a9e120f4ba6c8e75fef5a45637103002eab99f888ab8'), @('npm.ps1', 'e8aedc8c76d6cb9423b70ede071228f7cb1644094c114b8721ae6d121100d4fe'), @('node.exe', '48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e'))) {
      $h = (Get-FileHash (Join-Path $mn $w[0])).Hash.ToLower()
      WT "F2 MSI: $($w[0]) = тот же SHA-256, что в zip ($h)" { Need ($h -eq $w[1]) $h } $false '' 'R7'
    }
    WT 'F3 MSI: файлы npm = отпечаток 1bf3a748… (npm-self)' { Run $CHKPY -I -B $VL npm-self (Join-Path $mn 'node_modules\npm') "--expect=$NPMSELF" } $false '' 'R7'
  } catch { S "R7 FAIL | F MSI | $_" }
} else { S 'R7 SKIP F: MSI проверяется в админ-задании' }
$n = @(Select-String -Path "$R\summary.txt" -Pattern '^R7 PASS').Count; $f = @(Select-String -Path "$R\summary.txt" -Pattern '^R7 FAIL').Count
S "ТЕСТЫ РЕДАКЦИИ 7: PASS $n, FAIL $f"
