# Выполняет блоки INSTALL_CHECK.md по порядку в ОДНОЙ сессии Windows PowerShell 5.1 (как вставка в окно),
# затем Windows-тесты. Итоги: C:\wt_results\summary.txt
$ErrorActionPreference = 'Stop'
$R = 'C:\wt_results'
New-Item -ItemType Directory -Force $R | Out-Null
Start-Transcript -Path "$R\transcript.txt" -Force | Out-Null
function S($m) { Write-Host $m; "$m" | Add-Content -Encoding UTF8 -LiteralPath "$R\summary.txt" }
S "PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)"
$md = Get-Content -Raw -Encoding UTF8 "$PSScriptRoot\..\payload\INSTALL_CHECK.md"
$blocks = @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value })
S "блоков: $($blocks.Count)"
$global:MAIN_OK = $true
for ($i = 0; $i -lt $blocks.Count; $i++) {
  $t0 = Get-Date
  try {
    Invoke-Expression $blocks[$i]
    $okLine = Select-String -Path $global:LOG -Pattern "ШАГ ${i}: OK" -SimpleMatch -Quiet
    S ("блок {0}: выполнен, строка 'ШАГ {0}: OK' в логе: {1}, {2:n0} с" -f $i, $okLine, ((Get-Date) - $t0).TotalSeconds)
    if (-not $okLine) { $global:MAIN_OK = $false; break }
  } catch {
    S "блок ${i}: СТОП: $_"
    $global:MAIN_OK = $false
    break
  }
}
S "ОСНОВНОЙ ПРОГОН: $(if ($global:MAIN_OK) {'ВСЕ ШАГИ OK'} else {'ОСТАНОВЛЕН'})"
try { . "$PSScriptRoot\win_tests.ps1" } catch { S "win_tests упал: $_" }
Stop-Transcript | Out-Null
