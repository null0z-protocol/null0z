@echo off
rem One click: builds the test-network programs, then runs the start program here.
cd /d "%~dp0.."
set BIN=target\test-network\release
rem Built from the source every time: cargo redoes only what changed, so a program never stays older than the
rem code it runs beside. A build that fails leaves the last programs in place.
if exist "%USERPROFILE%\.cargo\bin" set PATH=%USERPROFILE%\.cargo\bin;%PATH%
for /d %%D in ("%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs*") do set PATH=%%D\mingw64\bin;%PATH%
for /d %%D in ("%LOCALAPPDATA%\cmake\cmake-*") do set PATH=%%D\bin;%PATH%
cargo build --release --offline --features test-network -p node -p wallet -p start --target-dir target\test-network
%BIN%\start.exe data 18444 %1
pause
