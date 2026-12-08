@echo off
rem One click: builds the test-network programs the first time, then runs the start program here.
cd /d "%~dp0"
set BIN=target\test-network\release
if not exist %BIN%\start.exe cargo build --release --features test-network -p node -p wallet -p start --target-dir target\test-network
%BIN%\start.exe
pause
