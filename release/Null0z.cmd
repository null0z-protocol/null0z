@echo off
rem One click for the public test network, from a released folder: nothing is built. Everything it keeps is in
rem the directory data beside it; the nodes to join first are copied there once.
cd /d "%~dp0"
if not exist data mkdir data
if not exist data\peers copy /y peers data\peers >nul
start.exe data 18445
pause
