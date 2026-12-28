@echo off
rem Makes the public test network's release for Windows: the app and the programs it needs, the launchers, the nodes to join
rem first (release\peers), a note and BUILDINFO.txt, in one folder and one zip under target\release-public.
rem The programs are built exactly as shipped: from a clean commit, from Cargo.lock, with no network, stamped
rem with the commit. BUILDINFO.txt says what built them, so anyone can build the same commit and compare the
rem SHA-256 of each program. Sign afterwards:
rem   wallet release-sign <release number> null0z.exe null0z-picture.exe node.exe wallet.exe start.exe Console.cmd Wallet.cmd Miner.cmd Node.cmd README.txt peers BUILDINFO.txt < release.words
rem (in the folder, then zip again). Every file is signed: a launcher or the peers file changed in the zip runs
rem or joins what it names.
rem The app is null0z-apps at the commit release\app names, in a folder beside this one, which is named coin: it links
rem this checkout's crate rpc by path, and picture in it, the program that opens NFTs' pictures, its crate nft. NULL0Z_APP names another place for it.
rem Usage: make.cmd [target directory], target\public-test by default.
cd /d "%~dp0.."
set OUT=target\release-public
set DIR=%OUT%\null0z-testnet-1
set TARGET=%~1
if "%TARGET%"=="" set TARGET=target\public-test
set FEATURES=public-test-network
git diff --quiet HEAD -- crates vendor Cargo.toml Cargo.lock .cargo || (echo the source differs from the commit: commit first & exit /b 1)
for /f %%c in ('git rev-parse HEAD') do set NULL0Z_COMMIT=%%c
set APP=%NULL0Z_APP%
if "%APP%"=="" set APP=%CD%\..\null0z-apps
set /p APP_COMMIT=<release\app
set HAVE=
for /f %%c in ('git -C "%APP%" rev-parse HEAD') do set HAVE=%%c
if not "%HAVE%"=="%APP_COMMIT%" (echo the app in %APP% is not at %APP_COMMIT%, the commit release\app names & exit /b 1)
git -C "%APP%" diff --quiet HEAD || (echo the app's source differs from its commit & exit /b 1)
set HAVE=
for /f %%c in ('git -C "%APP%\..\coin" rev-parse HEAD') do set HAVE=%%c
if not "%HAVE%"=="%NULL0Z_COMMIT%" (echo the app would link another commit of the coin: %APP%\..\coin & exit /b 1)
for %%d in ("%APP%\..") do set SOURCE=%%~fd
rem Where cargo keeps the crates' source is written into messages in the program, by Rust and by RandomX's C++:
rem the same name stands for it on every machine.
set HOME_CARGO=%CARGO_HOME%
if "%HOME_CARGO%"=="" set HOME_CARGO=%USERPROFILE%\.cargo
set CFLAGS=-ffile-prefix-map=%HOME_CARGO%=cargo
set CXXFLAGS=%CFLAGS%
set REMAP=--config "target.x86_64-pc-windows-gnu.rustflags=['--remap-path-prefix=%HOME_CARGO%=cargo']"
rem The programs are stripped after the build, on the copies below.
set CARGO_PROFILE_RELEASE_STRIP=false
set CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
cargo build --release --locked --offline --features %FEATURES% -p node -p wallet -p start --target-dir %TARGET% %REMAP% || exit /b 1
rem The app's only C is AWS-LC's. Its build leaves its own source's path out, in the short form Windows has for it
rem (CARGO~1): a name for that path given here would hold on one machine and not on another.
set CFLAGS=
set CXXFLAGS=
set CARGO_PROFILE_RELEASE_STRIP=
set CARGO_PROFILE_RELEASE_DEBUG=
rem The app's folder has no .cargo\config.toml, so the linker is told here, as this one tells it for the programs, to
rem write no time into the program.
set REMAP=--config "target.x86_64-pc-windows-gnu.rustflags=['--remap-path-prefix=%HOME_CARGO%=cargo', '--remap-path-prefix=%SOURCE%=null0z', '-Clink-arg=-Wl,--no-insert-timestamp']"
pushd "%APP%"
cargo build --release --locked --offline --features %FEATURES% --target-dir %~dp0..\%OUT%-app %REMAP% || exit /b 1
popd
rem A project of its own, with a Cargo.lock of its own: what opens a stranger's files is linked into no other program.
pushd "%APP%\picture" || exit /b 1
cargo build --release --locked --offline --target-dir %~dp0..\%OUT%-picture %REMAP% || exit /b 1
popd
if exist %DIR% rmdir /s /q %DIR%
mkdir %DIR%
for %%f in (node wallet start) do copy /y %TARGET%\release\%%f.exe %DIR% >nul || exit /b 1
rem -p keeps the time out of the program.
for %%f in (node wallet start) do strip -p %DIR%\%%f.exe || exit /b 1
copy /y %OUT%-app\release\null0z.exe %DIR% >nul || exit /b 1
copy /y %OUT%-picture\release\null0z-picture.exe %DIR% >nul || exit /b 1
for %%f in (Console.cmd Wallet.cmd Miner.cmd Node.cmd README.txt peers) do copy /y release\%%f %DIR% >nul || exit /b 1
set INFO=%DIR%\BUILDINFO.txt
(
  echo commit %NULL0Z_COMMIT%
  echo command release\make.cmd, which runs cargo build --release --locked --offline --features %FEATURES% -p node -p wallet -p start
  echo with CARGO_PROFILE_RELEASE_STRIP=false and CARGO_PROFILE_RELEASE_DEBUG=line-tables-only, then strip -p on each
  echo app null0z-apps %APP_COMMIT%, built in its folder with cargo build --release --locked --offline --features %FEATURES%
  echo picture the folder picture of the same commit, built there with cargo build --release --locked --offline
  echo paths of the crates' source written as "cargo" ^(--remap-path-prefix, -ffile-prefix-map^)
  echo profile release, settings in Cargo.toml and .cargo\config.toml at that commit
  rustc -vV
  cargo -V
  for /f "delims=" %%v in ('gcc --version ^| findstr /n "^" ^| findstr "^1:"') do echo gcc %%v
  for /f "delims=" %%v in ('strip --version ^| findstr /n "^" ^| findstr "^1:"') do echo strip %%v
  for /f "delims=" %%v in ('cmake --version ^| findstr /n "^" ^| findstr "^1:"') do echo %%v
  echo.
  echo SHA-256
  for %%f in (null0z null0z-picture node wallet start) do for /f "skip=1 delims=" %%h in ('certutil -hashfile %DIR%\%%f.exe SHA256 ^| findstr /v "CertUtil"') do echo %%h  %%f.exe
  for /f "skip=1 delims=" %%h in ('certutil -hashfile Cargo.lock SHA256 ^| findstr /v "CertUtil"') do echo %%h  Cargo.lock
) > %INFO%
if exist %OUT%\null0z-testnet-1-windows-x64.zip del %OUT%\null0z-testnet-1-windows-x64.zip
%SystemRoot%\System32\tar.exe -a -c -f %OUT%\null0z-testnet-1-windows-x64.zip -C %OUT% null0z-testnet-1 || exit /b 1
type %INFO%
echo made %OUT%\null0z-testnet-1-windows-x64.zip
