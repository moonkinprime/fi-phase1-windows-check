# Сценарии поиска Python 3.14 (Find-Python314 из шага 0) на настоящей Windows. НЕ часть инструкции.
# Порядок: образ раннера как есть -> удалены только записи «Программы и компоненты» -> полная очистка ->
# искусственные остатки по одному -> чисто. Всё это только на одноразовой VM.
$ErrorActionPreference = 'Stop'
$global:R = 'C:\wt_results'
. "$PSScriptRoot\common.ps1"
New-Item -ItemType Directory -Force D:\scen | Out-Null
Copy-Item payload\requirements-py314.lock, payload\package.json, payload\package-lock.json, payload\verify_locks.py D:\scen\
Use-SingleNode
$md = Get-Content -Raw -Encoding UTF8 "$PSScriptRoot\..\payload\INSTALL_CHECK.md"
$b0 = @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```'))[0].Groups[1].Value -replace [regex]::Escape('D:\crypto_platform'), 'D:\scen'
Invoke-Expression $b0
S "---- Python 3.14: сценарии Find-Python314"
function Scen($name, [bool]$expectFound, [string]$mustContain = '') {
  $f = @(Find-Python314)
  $groups = ($f | ForEach-Object { ($_ -split ':')[0] } | Group-Object | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '
  $ok = (($f.Count -gt 0) -eq $expectFound) -and (-not $mustContain -or ($f -join "`n") -like "*$mustContain*")
  S ("PY314 {0} | {1} | находок {2} ({3})" -f $(if ($ok) {'PASS'} else {'FAIL'}), $name, $f.Count, $groups)
  foreach ($x in $f) { S "    $x" }
}
Scen 'S1 образ раннера как есть (3.14.11 для всех + 3.15/3.13/3.11)' $true 'Windows Installer'
foreach ($u in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
  foreach ($e in @(Get-ChildItem -LiteralPath $u)) { if ($e.GetValue('DisplayName', '') -match '^Python 3\.14') { Remove-Item -LiteralPath $e.PSPath -Recurse -Force } }
}
Scen 'S2 удалены только записи «Программы и компоненты» (остатки MSI/PEP 514/кеш)' $true 'Windows Installer'
Remove-Python314 -logdir $R
Scen 'S3 после очистки образа' $false
S "  файлы образа C:\hostedtoolcache\windows\Python\3.14.11 остались: $(Test-Path C:\hostedtoolcache\windows\Python\3.14.11\x64\python.exe) (НЕ находятся: папка не стандартная и нигде не зарегистрирована = ограничение)"
$t = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python314'; New-Item -ItemType Directory -Force $t | Out-Null
Scen 'S4 пустая папка Python314 у пользователя' $true 'папка'
Remove-Item -Recurse -Force $t
New-Item -Force 'HKCU:\Software\Python\PythonCore\3.14\InstallPath' | Out-Null
Scen 'S5 осталась ветка HKCU PythonCore\3.14' $true 'PEP 514'
Remove-Item -Recurse -Force 'HKCU:\Software\Python\PythonCore\3.14'
New-Item -Force 'HKCU:\Software\Python\ContinuumAnalytics\3.14.2' | Out-Null
Scen 'S6 3.14 другого поставщика (PEP 514, не PythonCore)' $true 'ContinuumAnalytics'
Remove-Item -Recurse -Force 'HKCU:\Software\Python\ContinuumAnalytics'
$pc = Join-Path $env:LOCALAPPDATA 'Package Cache\{00000000-0000-0000-0000-000000000314}v3.14.9150.0'; New-Item -ItemType Directory -Force $pc | Out-Null; Set-Content "$pc\core.msi" 'x'
Scen 'S7 остаток в Package Cache пользователя' $true 'Package Cache'
Remove-Item -Recurse -Force (Split-Path $pc)
$u = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{00000000-0000-0000-0000-000000000314}'; New-Item -Force $u | Out-Null; Set-ItemProperty $u DisplayName 'Python 3.14.9 (64-bit)'
Scen 'S8 запись «Программы и компоненты» без файлов' $true 'Uninstall'
Remove-Item -Recurse -Force $u
New-Item -ItemType Directory -Force C:\fakepath314 | Out-Null; Copy-Item $CHKPY C:\fakepath314\python3.14.exe; $oldPath = $env:Path; $env:Path = "C:\fakepath314;$env:Path"
Scen 'S9 python3.14.exe в PATH' $true 'PATH'
$env:Path = $oldPath; Remove-Item -Recurse -Force C:\fakepath314
Scen 'S10 итог: чисто перед основным прогоном' $false
