@echo off
rem Makes the public test network's release for Windows: the three programs, the launcher, the nodes to join
rem first (release\peers) and a note, in one folder and one zip under target\release-public. Sign afterwards:
rem   wallet release-sign node.exe wallet.exe start.exe < release.words   (in the folder, then zip again)
cd /d "%~dp0.."
set OUT=target\release-public
set DIR=%OUT%\null0z-testnet-1
cargo build --release --locked --features public-test-network -p node -p wallet -p start --target-dir target\public-test || exit /b 1
if exist %DIR% rmdir /s /q %DIR%
mkdir %DIR%
for %%f in (node wallet start) do copy /y target\public-test\release\%%f.exe %DIR% >nul || exit /b 1
for %%f in (Null0z.cmd README.txt peers) do copy /y release\%%f %DIR% >nul || exit /b 1
if exist %OUT%\null0z-testnet-1-windows-x64.zip del %OUT%\null0z-testnet-1-windows-x64.zip
%SystemRoot%\System32\tar.exe -a -c -f %OUT%\null0z-testnet-1-windows-x64.zip -C %OUT% null0z-testnet-1 || exit /b 1
echo made %OUT%\null0z-testnet-1-windows-x64.zip
