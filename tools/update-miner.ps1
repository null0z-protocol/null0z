# Keeps an unattended Windows miner of the public test network current (docs/running.md): the source at the
# tag `deployed`, which moves once the relays have passed a release, rebuilt when it moves; the chain set aside when
# the network starts a new one (release/chain changes), keeping the node's identity and peers; the miner running
# hidden at below-normal priority and unlisted (no peer learns its address, from protocol 14). A commit that is not a
# fast-forward of the one built is refused, and an older one is never gone back to. Everything it does goes in
# update.log.
#
# Layout under $env:NULL0Z_ROOT (%USERPROFILE%\null0z if unset): src (`git clone --branch deployed` of the
# repository), bin, chain, address (the address to mine to), and the empty file fast for RandomX's fast mode
# (2 GB a thread). Needs Git, Rust (x86_64-pc-windows-gnu), WinLibs MinGW-w64 and CMake under %LOCALAPPDATA%\cmake.
# Run it every 10 minutes and at sign-in from a scheduled task:
#   powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File <this file>
$root = if ($env:NULL0Z_ROOT) { $env:NULL0Z_ROOT } else { Join-Path $env:USERPROFILE 'null0z' }
$src = Join-Path $root 'src'
$bin = Join-Path $root 'bin'
$chainDir = Join-Path $root 'chain'
$log = Join-Path $root 'update.log'
function Write-Log($text) { Add-Content -Path $log -Value ('{0:u}  {1}' -f (Get-Date).ToUniversalTime(), $text) -Encoding utf8 }
function Get-Miner { Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.ExecutablePath -eq (Join-Path $bin 'node.exe') } }
function Stop-Miner($why) { foreach ($p in Get-Miner) { Stop-Process -Id $p.ProcessId -Force; Write-Log "stopped the miner: $why" }; Start-Sleep 3 }

$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
foreach ($d in Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Directory -Filter 'BrechtSanders.WinLibs*' -ErrorAction SilentlyContinue) { $env:PATH = "$($d.FullName)\mingw64\bin;$env:PATH" }
foreach ($d in Get-ChildItem "$env:LOCALAPPDATA\cmake" -Directory -Filter 'cmake-*' -ErrorAction SilentlyContinue) { $env:PATH = "$($d.FullName)\bin;$env:PATH" }

git -C $src fetch -q --force origin refs/tags/deployed:refs/tags/deployed
if ($LASTEXITCODE -ne 0) { Write-Log 'GitHub not reached; trying again next time' }
$have = git -C $src rev-parse HEAD
$want = git -C $src rev-parse -q --verify 'refs/tags/deployed^{commit}'
if ($LASTEXITCODE -ne 0) { $want = $have }
git -C $src merge-base --is-ancestor $want $have
if ($LASTEXITCODE -eq 0) { $want = $have }
# Only a fast-forward is taken: a rewritten history is refused and the miner keeps its last build.
$refused = $false
if ($have -ne $want) {
    git -C $src merge -q --ff-only $want 2>$null
    if ($LASTEXITCODE -ne 0) { $refused = $true; Write-Log "refused $($want.Substring(0, 7)): not a fast-forward of $($have.Substring(0, 7))" }
}
if (-not $refused -and ($have -ne $want -or -not (Test-Path (Join-Path $bin 'node.exe')))) {
    Write-Log "building $($want.Substring(0, 7)) (was $($have.Substring(0, 7)))"
    Push-Location $src
    cargo build --release --locked --features public-test-network -p node -p wallet --target-dir target/public-test *> (Join-Path $root 'build.log')
    $built = $LASTEXITCODE
    Pop-Location
    if ($built -ne 0) { Write-Log 'the build failed (build.log); the miner keeps running the last build'; exit 1 }
    Stop-Miner 'a new build'
    New-Item -ItemType Directory -Force $bin | Out-Null
    Copy-Item "$src\target\public-test\release\node.exe", "$src\target\public-test\release\wallet.exe" $bin -Force
}

$chain = (Get-Content "$src\release\chain" -Raw).Trim()
$mark = Join-Path $root 'chain-name'
if ((Test-Path $mark) -and ((Get-Content $mark -Raw).Trim() -ne $chain) -and (Test-Path $chainDir)) {
    Stop-Miner 'a new chain'
    $old = Join-Path $root ('old-' + (Get-Date -Format 'yyyyMMdd-HHmm'))
    Move-Item $chainDir $old
    New-Item -ItemType Directory $chainDir | Out-Null
    foreach ($f in 'identity', 'peers') { if (Test-Path "$old\$f") { Copy-Item "$old\$f" $chainDir } }
    Write-Log "new chain ($chain); the old one is in $old"
}
Set-Content -Path $mark -Value $chain -Encoding ascii

if (-not (Get-Miner)) {
    $peers = Get-Content "$src\release\peers" | Where-Object { $_.Trim() }
    $arguments = @($chainDir, '127.0.0.1:18447')
    # A home miner keeps its address to itself; a build from before protocol 14 would take the flag for a peer.
    if (Select-String -Path "$src\crates\node\src\main.rs" -Pattern '--unlisted' -SimpleMatch -Quiet) { $arguments += '--unlisted' }
    $arguments += '--mine', (Join-Path $root 'address')
    if (Test-Path (Join-Path $root 'fast')) { $arguments += '--fast' }
    $arguments += $peers
    $p = Start-Process -FilePath (Join-Path $bin 'node.exe') -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $root 'node.log') -RedirectStandardError (Join-Path $root 'node.err')
    Start-Sleep 2
    (Get-Process -Id $p.Id).PriorityClass = 'BelowNormal'
    Write-Log "started the miner ($(git -C $src rev-parse --short HEAD), pid $($p.Id))"
}
