@echo off
rem Install Chatty for you on Windows, or upgrade it: double-click this file,
rem or run it in a terminal. It needs Rust, from https://rustup.rs (which also
rem offers the Visual Studio C++ build tools that Rust uses on Windows).
rem
rem   install.bat          waits for a key at the end, so the window stays open
rem   install.bat /quiet   does not wait (for scripts)
rem
rem The work is done by install.ps1, next to this file. Windows does not run
rem PowerShell scripts by default; -ExecutionPolicy Bypass allows this one run.
setlocal
set "wait=yes"
if /i "%~1"=="/quiet" (set "wait=") else if not "%~1"=="" (
    echo error: unknown option %1 ^(the only option is /quiet^)
    exit /b 1
)
rem Opened from inside the ZIP, Windows extracts this file alone, to a temporary folder.
if not exist "%~dp0install.ps1" (
    echo error: install.ps1 is not next to install.bat. Unpack the whole ZIP first ^(right-click it,
    echo "Extract All..."^), then run install.bat in the unpacked folder.
    set "status=1"
    goto end
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
set "status=%errorlevel%"
:end
if defined wait pause
exit /b %status%
