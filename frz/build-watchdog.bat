@echo off
REM build-watchdog.bat — compile the Angerona resilience/anti-tamper Watchdog
REM (BL-01/BL-09). Produces AngeronaSuite\angerona_watchdog.exe.
setlocal
where go >nul 2>&1
if errorlevel 1 (
    echo [WD] ERROR: Go compiler not found. Install from https://go.dev/dl/
    exit /b 1
)
cd /d "%~dp0" || goto :err
set "GOWORK=off"
if not exist go.mod goto :err
if not exist go.sum goto :err
echo [WD] Verifying pinned dependencies...
go mod download || goto :err
go mod verify || goto :err
echo [WD] Compiling angerona_watchdog.exe ...
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o ..\angerona_watchdog.exe angerona_watchdog.go || goto :err
echo [WD] Build successful: AngeronaSuite\angerona_watchdog.exe
exit /b 0
:err
echo [WD] Build FAILED.
exit /b 1
