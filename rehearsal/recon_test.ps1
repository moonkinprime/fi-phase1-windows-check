# Проверка файла разведки (recon.txt) на VM с теми же странностями, что на ПК: 0 внутри DisplayName, закрытая папка в PATH,
# остатки Python 3.14. Система до и после должна совпасть. НЕ часть инструкции.
param([string]$Results = 'C:\wt_results')
$ErrorActionPreference = 'Stop'
$global:R = $Results; New-Item -ItemType Directory -Force $R | Out-Null
. "$PSScriptRoot\..\ci\common.ps1"
$fail = 0; function Bad($m) { S "REC FAIL | $m"; $script:fail++ }
Use-SingleNode
$k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\roblox-player'
New-Item -Force $k | Out-Null; [Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\roblox-player', 'DisplayName', "Roblox$([char]0)Player")
New-Item -ItemType Directory -Force C:\closed | Out-Null; icacls C:\closed /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' | Out-Null
$env:Path = "$env:Path;C:\nofolder;"
$before = Sys-State; $sh = Tree-Digest $SHARED_CI
$code = @'
iex ([IO.File]::ReadAllText('D:\crypto_steps\0.txt'))
$env:Path = "$env:Path;C:\closed"; $PATH_ORIG = "$PATH_ORIG;C:\closed"
iex ([IO.File]::ReadAllText('D:\crypto_steps\recon.txt'))
exit
'@
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
$t = Get-Date; $o = @(& powershell.exe -NoProfile -EncodedCommand $enc 2>&1 | ForEach-Object { "$_" }); S "код $LASTEXITCODE, $([int]((Get-Date) - $t).TotalSeconds) с"
[IO.File]::WriteAllLines("$R\recon_console.txt", [string[]]$o, $U8)
$f = Get-ChildItem D:\crypto_platform\recon_2*.txt | Select-Object -Last 1
if (-not $f) { Bad 'нет файла разведки' } else {
  Copy-Item $f.FullName $R; $x = [IO.File]::ReadAllText($f.FullName)
  foreach ($w in 'РАЗВЕДКА: конец', 'ИСПОРЧЕНО | HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\roblox-player | [DisplayName] тип 1, байт 28, <Roblox<0>Player<0>>', 'RegState целиком', 'RESULT snapshot: OK', 'https://api.nuget.org/v3/index.json | 200') { if (-not $x.Contains($w)) { Bad "в файле нет: $w" } }
  foreach ($m in [regex]::Matches($x, '(?m)^!! .*$')) { S "  $($m.Value)" }
}
$after = Sys-State; $d = @(Compare-Object $before $after); foreach ($z in $d) { S "  система: $($z.SideIndicator) $($z.InputObject)" }
if ($d.Count) { Bad 'система изменилась' }
if ((Tree-Digest $SHARED_CI) -ne $sh) { Bad 'общий Node изменился' }
S "после разведки в D:\crypto_platform: $((Get-ChildItem D:\crypto_platform -Force | ForEach-Object { $_.Name }) -join ', ')"
S "ИТОГ CI: $(if ($fail) { 'FAIL' } else { 'OK' }) (разведка)"
exit $(if ($fail) { 1 } else { 0 })
