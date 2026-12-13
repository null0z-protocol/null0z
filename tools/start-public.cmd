@echo off
rem One click for the public test network: builds its programs, then runs the start program here with a
rem directory and a port of its own, beside the 5-second test network's. A role (wallet, miner or node) runs
rem that alone: start-public.cmd miner.
cd /d "%~dp0.."
set BIN=target\public-test\release
rem Built from the source every time: cargo redoes only what changed, so a program never stays older than the
rem code it runs beside. A build that fails leaves the last programs in place.
if exist "%USERPROFILE%\.cargo\bin" set PATH=%USERPROFILE%\.cargo\bin;%PATH%
for /d %%D in ("%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs*") do set PATH=%%D\mingw64\bin;%PATH%
for /d %%D in ("%LOCALAPPDATA%\cmake\cmake-*") do set PATH=%%D\bin;%PATH%
cargo build --release --offline --features public-test-network -p node -p wallet -p start --target-dir target\public-test
%BIN%\start.exe data-public 18445 %1
pause
