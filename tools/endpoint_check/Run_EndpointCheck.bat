:<<"::CMDLITERAL"
@echo off
goto :WINDOWS_START
::CMDLITERAL
exec sh "$(dirname "$0")/linux/Run_EndpointCheck.sh" "$@" #
exit 1 #
:WINDOWS_START
@echo off
title Endpoint Check Launcher
cd /d "%~dp0"

if not exist "EndpointCheck.ps1" goto missing
if not exist "EndpointCheck_Legacy.ps1" goto missing

powershell -NoProfile -Command "if ($PSVersionTable.PSVersion.Major -lt 5) { exit 9 }"
if errorlevel 9009 goto nops
if errorlevel 9 goto legacy

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0EndpointCheck.ps1"
goto end

:legacy
echo.
echo ==================================================
echo This PC has an old Windows / old PowerShell.
echo The full 65-check scan cannot run here, so the
echo LEGACY check (6 quick checks) will run instead.
echo ==================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0EndpointCheck_Legacy.ps1"
goto end

:nops
echo.
echo PowerShell was not found on this PC. The scan cannot run.
goto end

:missing
echo.
echo ERROR: EndpointCheck.ps1 or EndpointCheck_Legacy.ps1 is missing.
echo Keep all files from the zip in the same folder and run this again.

:end
echo.
pause
exit /b
