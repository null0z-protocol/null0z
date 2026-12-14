@echo off
rem A browser whose sites are reached through three relays of the network: nlz-router, the network's client,
rem opens Chrome, Edge or Firefox in a profile of its own set to use it. Closing this window stops it.
cd /d "%~dp0"
nlz-router.exe --browser
pause
