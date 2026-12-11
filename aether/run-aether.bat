@echo off
setlocal EnableDelayedExpansion

cd /d "%~dp0"

echo ==============================
echo   Aether - choose protocol
echo ==============================
echo.
echo   1) masque  - MASQUE over HTTP/3 (default)
echo   2) wg      - WireGuard (WARP)
echo   3) gool    - WireGuard inside MASQUE
echo   4) mim     - MASQUE inside MASQUE
echo.
set "PCHOICE="
set /p "PCHOICE=Select [1-4] (Enter = 1): "

set "PROTO=masque"
if "%PCHOICE%"=="2" set "PROTO=wg"
if "%PCHOICE%"=="3" set "PROTO=gool"
if "%PCHOICE%"=="4" set "PROTO=mim"

set "SNI_ARG="
if /i "!PROTO!"=="wg" goto run

echo.
echo ==============================
echo   Aether - choose the TLS SNI
echo ==============================
echo.
echo   1) auto    - test a list of names and keep the best (default)
echo   2) base    - www.cloudflare.com
echo   3) custom  - type your own server name
echo.
set "CHOICE="
set /p "CHOICE=Select [1-3] (Enter = 1): "

set "SNI=auto"
if "%CHOICE%"=="2" set "SNI=base"
if "%CHOICE%"=="3" (
    set "SNI="
    set /p "SNI=Enter SNI (e.g. discord.com): "
    if "!SNI!"=="" (
        echo No name entered, using auto.
        set "SNI=auto"
    )
)
set SNI_ARG=--masque-sni "!SNI!"
echo.
echo Using SNI: !SNI!

:run
echo.
echo Protocol: !PROTO!
echo Starting Aether...
echo Press Ctrl+C to stop, or just close this window.
echo.

aether.exe --protocol !PROTO! !SNI_ARG! %*
