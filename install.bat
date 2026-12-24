@echo off
rem Install Chatty for you on Windows, or upgrade it: double-click this file,
rem or run it in a terminal. It installs the ready-made chatty.exe (next to
rem this file in a release archive, or the latest release, downloaded and
rem checked). With /source it builds Chatty from source instead, which needs Rust,
rem from https://rustup.rs (with the Visual Studio C++ build tools it offers).
rem
rem   install.bat          waits for a key at the end, so the window stays open
rem   install.bat /quiet   does not wait, nor start Chatty's setup (for scripts)
rem   install.bat /source  builds from source (may be combined with /quiet)
rem   install.bat /older   replaces Chatty even with an older version
rem   install.bat /elsewhere   replaces a locked Chatty even with a program that is
rem                            not one of its releases on GitHub
rem   install.bat /admin   installs even with administrator rights
rem
rem The work is done by install.ps1, next to this file. Windows does not run
rem PowerShell scripts by default; -ExecutionPolicy Bypass allows this one run.
setlocal
rem This file's folder, read before shift (which moves %0 too).
set "here=%~dp0"
set "wait=yes"
set "options="
:options
if "%~1"=="" goto run
if /i "%~1"=="/quiet" (set "wait=" & set "options=%options% -NoSetup") else if /i "%~1"=="/source" (set "options=%options% -Source") else if /i "%~1"=="/older" (set "options=%options% -AllowOlder") else if /i "%~1"=="/elsewhere" (set "options=%options% -AllowElsewhere") else if /i "%~1"=="/admin" (set "options=%options% -AllowAdmin") else (
    echo error: unknown option %1 ^(the options are /quiet, /source, /older, /elsewhere and /admin^)
    exit /b 1
)
shift
goto options
:run
rem Opened from inside the ZIP, Windows extracts this file alone, to a temporary folder.
if not exist "%here%install.ps1" (
    echo error: install.ps1 is not next to install.bat. Unpack the whole ZIP first ^(right-click it,
    echo "Extract All..."^), then run install.bat in the unpacked folder.
    set "status=1"
    goto end
)
rem From PowerShell 7, this inherits a list of modules that Windows PowerShell
rem cannot use, and then lacks Get-FileHash. Without the list, it makes its own.
set "PSModulePath="
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%here%install.ps1" %options%
set "status=%errorlevel%"
:end
if defined wait pause
exit /b %status%
