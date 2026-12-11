@echo off
rem One click for the public test network: builds its programs the first time, then runs the start program here
rem with a directory and a port of its own, beside the 5-second test network's.
cd /d "%~dp0"
set BIN=target\public-test\release
if not exist %BIN%\start.exe cargo build --release --features public-test-network -p node -p wallet -p start --target-dir target\public-test
%BIN%\start.exe data-public 18445
pause
