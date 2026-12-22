# Одноразовая Windows 11 VM: повторяет задание GitHub Actions (admin или nonadmin) из .github/workflows/windows-check.yml
# на чистой Windows 11 и отдаёт результаты хосту (QEMU user network, 10.0.2.2:8000). НЕ часть инструкции.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$H = 'http://10.0.2.2:8000'
$U8 = New-Object System.Text.UTF8Encoding $false
function Note([string]$m) {
  $l = "$(Get-Date -Format s) $m"; [IO.File]::AppendAllText('C:\vmci\boot.txt', "$l`r`n", $U8)
  try { Invoke-WebRequest -UseBasicParsing -Uri "$H/note" -Method Post -Body ([Text.Encoding]::UTF8.GetBytes($l)) -TimeoutSec 20 | Out-Null } catch {}
}
function Up([string]$name, [string]$file) { try { Invoke-WebRequest -UseBasicParsing -Uri "$H/up/$name" -Method Put -InFile $file -TimeoutSec 600 | Out-Null; Note "uploaded $name" } catch { Note "upload $name FAILED: $($_.Exception.Message)" } }
$kind = (Get-Content C:\vmci\kind.txt -Raw).Trim()
$os = Get-CimInstance Win32_OperatingSystem
Note "vmrun start: kind=$kind; $($os.Caption) $($os.Version) build $($os.BuildNumber); PS $($PSVersionTable.PSVersion); user $(whoami); elevated $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
Note "ExecutionPolicy: $((Get-ExecutionPolicy -List | ForEach-Object { "$($_.Scope)=$($_.ExecutionPolicy)" }) -join ', '); UAC EnableLUA=$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA)"
Note "Defender: $(try { $m = Get-MpComputerStatus; "RealTime=$($m.RealTimeProtectionEnabled) AV=$($m.AntivirusEnabled)" } catch { 'n/a' }); Secure Boot: $(try { Confirm-SecureBootUEFI } catch { 'n/a' }); TPM: $(try { (Get-Tpm).TpmPresent } catch { 'n/a' })"
# Автообновление Windows на время прогона выключено (служба), чтобы оно не меняло систему посреди проверки
try { Stop-Service wuauserv -Force -ErrorAction Stop; Set-Service wuauserv -StartupType Disabled; Note 'Windows Update service stopped for the run' } catch { Note "wuauserv: $($_.Exception.Message)" }
# Буквы: CD -> R:, S:, ...; второй диск -> D: (как у раннера GitHub)
$l = [int][char]'R'
foreach ($v in @(Get-CimInstance Win32_Volume -Filter 'DriveType=5')) { Set-CimInstance -InputObject $v -Property @{ DriveLetter = "$([char]$l):" }; $l++ }
Get-Disk | Where-Object PartitionStyle -eq 'RAW' | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -UseMaximumSize -DriveLetter D | Format-Volume -FileSystem NTFS -NewFileSystemLabel Data -Confirm:$false | Out-Null
Note "D: $(Test-Path D:\); volumes: $((Get-Volume | Where-Object DriveLetter | ForEach-Object { "$($_.DriveLetter):$($_.FileSystemLabel)" }) -join ' ')"
$ws = 'D:\a\fi-phase1-windows-check\fi-phase1-windows-check'
New-Item -ItemType Directory -Force $ws, 'D:\a\_temp\_runner_file_commands' | Out-Null
Copy-Item -Recurse -Force C:\vmci\repo\* $ws
attrib -r "$ws\*.*" /s | Out-Null
# VM медленнее раннера: предел ожидания процесса обычного пользователя в ci/nonadmin_setup.ps1 (там по умолчанию 40 мин)
$env:FI_NONADMIN_CAP_MIN = '150'
$env:RUNNER_TEMP = 'D:\a\_temp'; $env:GITHUB_WORKSPACE = $ws; $env:CI = 'true'
$env:GITHUB_PATH = 'D:\a\_temp\_runner_file_commands\add_path.txt'; New-Item -ItemType File -Force $env:GITHUB_PATH | Out-Null
$global:EXTRA = @()
# rev7.5: сеть VM иногда обрывает загрузку (win11 №24: общий Node не скачался, прогон не начался). До 3 попыток; SHA-256/подпись проверяются как раньше
function Get-VmFile([string]$url, [string]$to) {
  for ($i = 1; ; $i++) {
    try { Remove-Item -Force -LiteralPath $to -ErrorAction SilentlyContinue; Invoke-WebRequest -UseBasicParsing $url -OutFile $to; return }
    catch { Note "загрузка $url, попытка ${i}: $($_.Exception.Message)"; if ($i -ge 3) { throw }; Start-Sleep 20 }
  }
}
# actions/setup-node: официальный zip Node 24.18.1 в C:\hostedtoolcache\windows\node\24.18.1\x64 (тот же путь, что у раннера); rev7.5: это общий Node «как на ПК», свою копию 24.24.0 ставит инструкция
try {
  $z = 'D:\a\_temp\node.zip'
  Get-VmFile 'https://nodejs.org/dist/v24.18.1/node-v24.18.1-win-x64.zip' $z
  Get-VmFile 'https://nodejs.org/dist/v24.18.1/SHASUMS256.txt' 'D:\a\_temp\node_sums.txt'
  $sums = [IO.File]::ReadAllText('D:\a\_temp\node_sums.txt')
  $want = ([regex]::Match($sums, '([0-9a-f]{64})\s+node-v24\.18\.1-win-x64\.zip')).Groups[1].Value
  $got = (Get-FileHash -Algorithm SHA256 $z).Hash.ToLower()
  if ($got -ne $want -or $got -ne 'ec56b84a7551893ab2324ebdfdc4ab974a63b4781162600b68a1293cc3e53765') { throw "node zip sha256 $got != $want / pinned ec56b84a…" }
  Expand-Archive $z 'C:\hostedtoolcache\windows\node\24.18.1' -Force
  Rename-Item 'C:\hostedtoolcache\windows\node\24.18.1\node-v24.18.1-win-x64' 'x64'
  $global:EXTRA += 'C:\hostedtoolcache\windows\node\24.18.1\x64'
  Note "node: $(& C:\hostedtoolcache\windows\node\24.18.1\x64\node.exe --version) zip sha256 $got"
} catch { Note "setup-node FAILED: $($_.Exception.Message)" }
function Step([string]$name, [string]$cmd) {
  # как шаг «shell: powershell» в GitHub Actions: новый процесс, PATH = добавленное через GITHUB_PATH + системный
  foreach ($x in @(Get-Content $env:GITHUB_PATH -ErrorAction SilentlyContinue)) { if ($x -and $global:EXTRA -notcontains $x) { $global:EXTRA = @($x) + $global:EXTRA } }
  $mp = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
  $env:Path = (@($global:EXTRA) + @($mp -split ';' | Where-Object { $_ })) -join ';'
  $log = "D:\a\_temp\step_$name.log"
  Note "step ${name}: start"
  $p = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "$cmd; if ((Test-Path -LiteralPath variable:\LASTEXITCODE)) { exit `$LASTEXITCODE }" -WorkingDirectory $ws -PassThru -NoNewWindow -RedirectStandardOutput $log -RedirectStandardError "$log.err"
  # НЕ -Wait: в PowerShell 5.1 он ждёт и всех потомков, а prepare_base/nonadmin_run запускают «старый бот» pythonw,
  # который работает бесконечно (на раннере GitHub шаг ждёт только сам процесс). Ждём только процесс шага.
  $null = $p.Handle; $p.WaitForExit()
  Note "step ${name}: exit $($p.ExitCode)"
  return $p.ExitCode
}
function Install-ImagePython314 {
  # Образ GitHub windows-2025 содержит Python 3.14.11, установленный для всех официальным установщиком в
  # C:\hostedtoolcache\windows\Python\3.14.11\x64 (сценарии PY314 S1/S2 и очистка Remove-Python314 рассчитаны на это).
  # На чистой Windows 11 его нет: ставим так же, чтобы VM повторяла исходное состояние раннера. НЕ часть инструкции.
  try {
    $pe = 'D:\a\_temp\py31411.exe'
    Get-VmFile 'https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe' $pe
    $sg = Get-AuthenticodeSignature $pe
    if ($sg.Status -ne 'Valid' -or $sg.SignerCertificate.Subject -notmatch 'Python Software Foundation') { throw "подпись $($sg.Status) $($sg.SignerCertificate.Subject)" }
    $lp = Start-Process $pe -Wait -PassThru -ArgumentList '/quiet', 'InstallAllUsers=1', 'TargetDir=C:\hostedtoolcache\windows\Python\3.14.11\x64', 'Include_launcher=0', 'Shortcuts=0', 'PrependPath=0', '/log', 'D:\a\_temp\image314.log'
    Note "image-like Python 3.14.11 for all users: exit $($lp.ExitCode); python.exe $(Test-Path C:\hostedtoolcache\windows\Python\3.14.11\x64\python.exe); подпись $($sg.Status) $($sg.SignerCertificate.Subject); sha256 $((Get-FileHash $pe).Hash)"
  } catch { Note "image-like Python 3.14.11 FAILED: $($_.Exception.Message)" }
}
$codes = [ordered]@{}
Install-ImagePython314
if ($kind -eq 'admin') {
  foreach ($s in @(@('prepare_base', ". '.\ci\prepare_base.ps1'"), @('py314', 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ci\py314_scenarios.ps1'),
                   @('hostile', ". '.\ci\hostile.ps1'"), @('all', '$PSVersionTable | Out-String | Write-Host; powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ci\all.ps1'))) {
    $c = Step $s[0] $s[1]; $codes[$s[0]] = $c
    if ($c -ne 0) { break }
  }
} else {
  # На образе GitHub (и на ПК kaneki) лаунчер py.exe уже стоит для всех в C:\Windows; nonadmin_run.ps1 на это рассчитывает.
  # На чистой Windows 11 его нет: ставим ТОЛЬКО лаунчер для всех из того же установщика 3.12.10 (сам Python не ставится).
  try {
    $pe = 'D:\a\_temp\py312.exe'
    Get-VmFile 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe' $pe
    $sg = Get-AuthenticodeSignature $pe
    $lp = Start-Process $pe -Wait -PassThru -ArgumentList '/quiet', 'InstallAllUsers=0', 'Include_core=0', 'Include_exe=0', 'Include_dev=0', 'Include_lib=0', 'Include_tcltk=0', 'Include_doc=0', 'Include_pip=0', 'Include_test=0', 'Include_launcher=1', 'InstallLauncherAllUsers=1', 'Shortcuts=0', '/log', 'D:\a\_temp\launcher.log'
    Note "py launcher for all users: exit $($lp.ExitCode); C:\Windows\py.exe $(Test-Path C:\Windows\py.exe); подпись $($sg.Status) $($sg.SignerCertificate.Subject); sha256 $((Get-FileHash $pe).Hash)"
  } catch { Note "py launcher FAILED: $($_.Exception.Message)" }
  $codes['nonadmin_setup'] = Step 'nonadmin_setup' ". '.\ci\nonadmin_setup.ps1'"
}
# результаты как ci/push_results.ps1 (без git): C:\wt_results, логи D:\crypto_platform, логи шагов
$out = 'D:\a\_temp\results'; New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item -Recurse -Force -ErrorAction SilentlyContinue C:\wt_results\* $out
if ($kind -eq 'admin') {
  Get-ChildItem D:\crypto_platform -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.txt','.log','.json' -and $_.Name -notlike 'snapshot_*.json' -and $_.Name -notlike 'package*.json' -and $_.Length -lt 20MB } | Copy-Item -Destination $out
  Copy-Item D:\crypto_platform\.npmrc "$out\project.npmrc" -ErrorAction SilentlyContinue
  Get-ChildItem D:\crypto_platform\npm-logs -File -ErrorAction SilentlyContinue | Copy-Item -Destination $out
}
New-Item -ItemType Directory -Force "$out\_vm" | Out-Null
Copy-Item D:\a\_temp\step_*.log*, D:\a\_temp\launcher*.log, D:\a\_temp\image314*.log "$out\_vm\" -ErrorAction SilentlyContinue
$codes.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" } | Set-Content -Encoding UTF8 "$out\_vm\step_codes.txt"
Copy-Item C:\vmci\boot.txt "$out\_vm\" -ErrorAction SilentlyContinue
Compress-Archive -Path "$out\*" -DestinationPath D:\a\_temp\results.zip -Force
Up "results-$kind.zip" D:\a\_temp\results.zip
Note "DONE $(($codes.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' ')"
Start-Sleep 5
try { Stop-Computer -Force -ErrorAction Stop } catch { Note "Stop-Computer: $($_.Exception.Message)" }
& "$env:SystemRoot\System32\shutdown.exe" /s /f /t 0
