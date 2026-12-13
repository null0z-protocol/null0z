@echo off
rem Mining alone: a node that mines to this computer's wallet, or to an address pasted the first time.
cd /d "%~dp0"
if not exist data mkdir data
if not exist data\peers copy /y peers data\peers >nul
start.exe data 18445 miner
pause
