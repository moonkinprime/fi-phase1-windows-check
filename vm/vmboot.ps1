# Одноразовая Windows 11 VM: первый вход. Копирует файлы с CD и запускает vmrun.ps1 задачей «с наивысшими правами»
# (как шаги задания GitHub Actions от администратора). НЕ часть инструкции.
$ErrorActionPreference = 'Continue'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
New-Item -ItemType Directory -Force C:\vmci | Out-Null
Copy-Item -Recurse -Force "$src\*" C:\vmci\
attrib -r C:\vmci\*.* /s | Out-Null
$a = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\vmci\vmrun.ps1' -WorkingDirectory C:\vmci
$p = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" -LogonType Interactive -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 6) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName vmci -Action $a -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName vmci
