@echo off
rem The wallet alone: it runs no node and does not mine, and reads the chain from the nodes in peers.
cd /d "%~dp0"
if not exist data mkdir data
if not exist data\peers copy /y peers data\peers >nul
start.exe data 18445 wallet
pause
