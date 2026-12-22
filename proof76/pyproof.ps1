# Доказательство для 7.6 (НЕ часть инструкции): пакет NuGet python 3.14.11 против установщика python.org на одноразовой VM.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$global:R = 'C:\wt_results'; New-Item -ItemType Directory -Force $R | Out-Null
. "$PSScriptRoot\..\ci\common.ps1"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$os = Get-CimInstance Win32_OperatingSystem; S "ОС: $($os.Caption) $($os.Version); PowerShell $($PSVersionTable.PSVersion); $(whoami)"
New-Item -ItemType Directory -Force C:\pp | Out-Null
$url = 'https://api.nuget.org/v3-flatcontainer/python/3.14.11/python.3.14.11.nupkg'
Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile C:\pp\python.3.14.11.nupkg
$sha = [Security.Cryptography.SHA256]::Create(); $s5 = [Security.Cryptography.SHA512]::Create(); $b = [IO.File]::ReadAllBytes('C:\pp\python.3.14.11.nupkg')
S "пакет: $url"; S "  байт $($b.Length); SHA-256 $([BitConverter]::ToString($sha.ComputeHash($b)).Replace('-','').ToLower()); SHA-512 $([Convert]::ToBase64String($s5.ComputeHash($b)))"
try {
  $ix = Invoke-RestMethod -UseBasicParsing 'https://api.nuget.org/v3/registration5-gz-semver2/python/3.14.11.json'
  $ce = Invoke-RestMethod -UseBasicParsing $ix.catalogEntry
  S "каталог nuget.org: id $($ce.id) $($ce.version); authors $($ce.authors); packageHashAlgorithm $($ce.packageHashAlgorithm); packageHash $($ce.packageHash); packageSize $($ce.packageSize); published $($ce.published)"
} catch { S "каталог nuget.org: не прочитан: $_" }
$ErrorActionPreference = 'Continue'
S "dotnet nuget verify --all:"; & dotnet nuget verify --all C:\pp\python.3.14.11.nupkg -v n 2>&1 | ForEach-Object { S "  $_" }; S "  код $LASTEXITCODE"
$ErrorActionPreference = 'Stop'
# Установщик python.org: сначала убрать предустановленный 3.14 образа (только VM), затем поставить теми же флагами, что редакция 7.5
Remove-Python314 -logdir $R
$exe = 'C:\pp\python-3.14.11-amd64.exe'
Invoke-WebRequest -UseBasicParsing 'https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe' -OutFile $exe
$h = (Get-FileHash $exe).Hash.ToLower(); $sig = Get-AuthenticodeSignature $exe
S "установщик python.org: SHA-256 $h; подпись $($sig.Status) $($sig.SignerCertificate.Subject)"
if ($h -ne '6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae') { throw 'не тот установщик' }
$p = Start-Process $exe -Wait -PassThru -ArgumentList '/quiet', 'TargetDir=C:\pp\inst', 'InstallAllUsers=0', 'PrependPath=0', 'AppendPath=0', 'Include_launcher=0', 'InstallLauncherAllUsers=0', 'AssociateFiles=0', 'Shortcuts=0', 'Include_test=0', 'Include_doc=0', 'Include_tcltk=0', 'Include_debug=0', 'Include_symbols=0'
S "установщик: код $($p.ExitCode)"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::ExtractToDirectory('C:\pp\python.3.14.11.nupkg', 'C:\pp\nu')
function Tree($d) { $t = @{}; foreach ($f in [IO.Directory]::GetFiles($d, '*', 'AllDirectories')) { $t[$f.Substring($d.Length + 1).Replace('\', '/')] = (Get-FileHash -LiteralPath $f).Hash.ToLower() }; return $t }
$n = Tree 'C:\pp\nu\tools'; $i = Tree 'C:\pp\inst'
$same = @(); $diff = @(); $onlyN = @()
foreach ($k in $n.Keys) { if (-not $i.ContainsKey($k)) { $onlyN += $k } elseif ($i[$k] -eq $n[$k]) { $same += $k } else { $diff += $k } }
$onlyI = @($i.Keys | Where-Object { -not $n.ContainsKey($_) })
S "файлов: пакет $($n.Count), установщик $($i.Count); совпало байт в байт $($same.Count); отличаются $($diff.Count); только в пакете $($onlyN.Count); только у установщика $($onlyI.Count)"
foreach ($x in ($diff | Sort-Object)) { S "  отличается: $x | пакет $($n[$x]) | установщик $($i[$x])" }
foreach ($x in ($onlyN | Sort-Object)) { S "  только в пакете: $x" }
$g = $onlyI | ForEach-Object { $q = $_.Split('/'); if ($_ -like '*/__pycache__/*') { 'кеш .pyc' } elseif ($q.Count -gt 2) { "$($q[0])/$($q[1])/…" } else { $_ } } | Group-Object | Sort-Object Name
foreach ($x in $g) { S "  только у установщика: $($x.Name): $($x.Count)" }
$pe = @($n.Keys | Where-Object { $_ -match '\.(exe|dll|pyd)$' } | Sort-Object); $bad = 0
foreach ($x in $pe) { $s = Get-AuthenticodeSignature -LiteralPath "C:\pp\nu\tools\$($x.Replace('/', '\'))"; if ($s.Status -ne 'Valid') { $bad++; S "  без действительной подписи: $x $($s.Status)" } }
S "исполняемых файлов в пакете $($pe.Count), без действительной подписи Authenticode $bad"
($n.Keys | Sort-Object | ForEach-Object { "$($n[$_])  $_" }) | Set-Content -Encoding UTF8 "$R\nuget_tools_sha256.txt"
($i.Keys | Sort-Object | ForEach-Object { "$($i[$_])  $_" }) | Set-Content -Encoding UTF8 "$R\installer_sha256.txt"
S "winver: $(& C:\pp\nu\tools\python.exe -I -c 'import sys; print(sys.winver, sys.version)')"
S "ИТОГ CI: OK (сравнение выполнено)"
