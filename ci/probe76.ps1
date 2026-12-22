$ErrorActionPreference = 'Stop'; $global:U8 = New-Object System.Text.UTF8Encoding($false); $global:R = 'D:\probe'; New-Item -ItemType Directory -Force $R | Out-Null
. "$PSScriptRoot\common.ps1"
function Between([string]$t, [string]$a, [string]$b) { $i = $t.IndexOf($a); $j = $t.IndexOf($b, $i + $a.Length); if ($i -lt 0 -or $j -lt 0) { throw "нет $a" }; $t.Substring($i, $j - $i) }
$md = [IO.File]::ReadAllText("$PSScriptRoot\..\payload\INSTALL_CHECK.md", [Text.Encoding]::UTF8).Replace("`r`n", "`n")
Add-Type 'public static class FiReg74 { public static string Preview(string s) { return s; } }'; $global:PAYLOAD = "$PSScriptRoot\..\payload"
$global:LOG = 'D:\probe\log.txt'; $global:UTF8NB = $global:U8; [IO.File]::WriteAllText($LOG, "начало`r`n")
Invoke-Expression (Between $md '  function global:LogW(' "`n")
Invoke-Expression (Between $md '  function global:Log { process' "`n")
Invoke-Expression (Between $md '  function global:Need(' "`n")
Invoke-Expression (Between $md '  function global:Invoke-Checked {' '  function global:RunOut')
Invoke-Expression (Between $md '  function global:Compare-Lines(' "`n  function global:")
Invoke-Expression (Between $md '  function global:Assert-PyPath(' "`n  function global:Assert-VenvStart")
$w = [IO.File]::ReadAllText("$PSScriptRoot\win_tests.ps1", [Text.Encoding]::UTF8).Replace("`r`n", "`n")
Invoke-Expression (Between $w 'function global:WT(' 'function Py(')
$t = [IO.File]::ReadAllText("$PSScriptRoot\rev741_tests.ps1", [Text.Encoding]::UTF8).Replace("`r`n", "`n")
$s3 = [IO.File]::ReadAllText("$PSScriptRoot\rev73_tests.ps1", [Text.Encoding]::UTF8).Replace("`r`n", "`n")
$HKCU73 = [Microsoft.Win32.Registry]::CurrentUser; $HKLM73 = [Microsoft.Win32.Registry]::LocalMachine
$global:B76 = @([regex]::Matches([IO.File]::ReadAllText("$PSScriptRoot\..\payload\INSTALL_CHECK.md", [Text.Encoding]::UTF8), '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value })
# настоящие строки файлов, выполненные ИЗ ФАЙЛА .ps1 (иначе в стеке не будет имени файла)
$p = "`$b741 = `$global:B76; `$HKCU73 = [Microsoft.Win32.Registry]::CurrentUser; `$HKLM73 = [Microsoft.Win32.Registry]::LocalMachine`n" + (Between $s3 'function Snap73(' "`nfunction ") + "`n" + (Between $t 'function global:FakeHive744(' '# ======== SEPNODE (rev7.5)') + "`n" + (Between $t 'function Once741(' "`n") + @'

$pp = ${function:global:Assert-PyPath}; $dir = 'D:\wt\ih_xx'
$w = '$sp[0] -ieq ''D:\crypto_platform'''; Once741 "$pp" $w; ${function:global:Assert-PyPath} = [scriptblock]::Create("$pp".Replace($w, "`$sp[0] -ieq '$dir'"))
$n = "$((Get-Command Assert-PyPath).Definition)"; S "подмена: $($n.Contains("`$sp[0] -ieq '$dir'")), параметры $((Get-Command Assert-PyPath).Parameters.Keys -join ',')"
${function:global:Assert-PyPath} = $pp; S "возврат: $("$(${function:global:Assert-PyPath})" -ceq "$pp"), параметры $((Get-Command Assert-PyPath).Parameters.Keys -join ',')"
try { Need $false 'x' } catch { S "стек: $($_.ScriptStackTrace -replace '\r?\n', ' <- ')" }
try { Compare-Lines @('a') @('b') $null $null 'x' } catch { S "стек инструкции: $($_.ScriptStackTrace -replace '\r?\n', ' <- ')" }
'@
[IO.File]::WriteAllText('D:\probe\p.ps1', $p, (New-Object System.Text.UTF8Encoding($true)))
& D:\probe\p.ps1
Get-Content -Encoding UTF8 D:\probe\summary.txt
$bad = @(Get-Content -Encoding UTF8 D:\probe\summary.txt | Where-Object { $_ -match '^R741 FAIL|False' }); $ok = @(Get-Content -Encoding UTF8 D:\probe\summary.txt | Where-Object { $_ -match '^R741 PASS' })
"PASS $($ok.Count), FAIL $($bad.Count)"; if ($bad.Count -or $ok.Count -ne 2) { exit 1 }; exit 0   # иначе код 3 от «cmd /c exit 3» внутри TESTFIX-04 станет кодом шага CI
