param([string]$Kind)
$ErrorActionPreference = 'Continue'
$out = "$env:RUNNER_TEMP\results"
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item -Recurse -Force -ErrorAction SilentlyContinue C:\wt_results\* $out
if ($Kind -eq 'admin') {
  Get-ChildItem D:\crypto_platform -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.txt','.log','.json' -and $_.Name -notlike 'snapshot_*.json' -and $_.Name -notlike 'package*.json' -and $_.Length -lt 20MB } | Copy-Item -Destination $out
  Copy-Item D:\crypto_platform\.npmrc "$out\project.npmrc" -ErrorAction SilentlyContinue
  Get-ChildItem D:\crypto_platform\npm-logs -File -ErrorAction SilentlyContinue | Copy-Item -Destination $out
}
git config user.name "windows-check"
git config user.email "windows-check@users.noreply.github.com"
$br = "results-$env:GITHUB_RUN_NUMBER-$env:GITHUB_RUN_ATTEMPT-$Kind"
git checkout --orphan $br
git rm -rf --cached . | Out-Null
New-Item -ItemType Directory -Force results | Out-Null
Copy-Item -Recurse -Force "$out\*" results\
git add results
git commit -m "results $br" | Out-Null
git push origin "HEAD:refs/heads/$br"
