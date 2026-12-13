@echo off
rem A node alone, which does not mine: it serves the chain to others, and relays if data\\relay holds the place others reach it at.
cd /d "%~dp0"
if not exist data mkdir data
if not exist data\peers copy /y peers data\peers >nul
start.exe data 18445 node
pause
