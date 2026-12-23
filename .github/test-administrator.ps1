# 'chatty guard lock' from a program without administrator rights, as you would start it.
# GitHub's machines let Windows give those rights without asking anyone, so all but the
# click is tested: Chatty asks Windows, and the part that runs as administrator does its work.
param([Parameter(Mandatory)] [string] $Chatty)
$ErrorActionPreference = 'Stop'
$locked = Join-Path $env:ProgramFiles 'Chatty\chatty.exe'
if (Test-Path $locked) { throw "$locked is there already" }
$agreed = (Get-FileHash $Chatty).Hash
$work = Join-Path $env:RUNNER_TEMP 'administrator'
New-Item -ItemType Directory -Path $work | Out-Null

# Run a command with the rights of an ordinary program, and wait for it: a scheduled task can.
function Ordinary($name, $command) {
  $script = Join-Path $work "$name.cmd"
  Set-Content -Path $script -Value @('@echo off', 'set CHATTY_NO_KEYRING=1', 'whoami /groups', $command, 'echo exit code %ERRORLEVEL%')
  $said = Join-Path $work "$name.txt"
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/d /c `"`"$script`" >`"$said`" 2>&1`""
  $who = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
  Register-ScheduledTask -TaskName "chatty-$name" -Action $action -Principal $who -Force | Out-Null
  Start-ScheduledTask -TaskName "chatty-$name"
  for ($try = 0; $try -lt 60; $try++) {
    Start-Sleep -Seconds 1
    if ((Test-Path $said) -and (Get-Content -Raw $said) -match 'exit code (\d+)') { break }
  }
  Get-ScheduledTaskInfo -TaskName "chatty-$name" | Format-List LastTaskResult | Out-String | Write-Host
  Unregister-ScheduledTask -TaskName "chatty-$name" -Confirm:$false
  $text = if (Test-Path $said) { Get-Content -Raw $said } else { '' }
  Write-Host $text
  if ($text -notmatch 'S-1-16-8192') { throw "$name did not run as an ordinary program" }
  if ($text -notmatch 'exit code 0') { throw "$name failed" }
}

Ordinary 'lock' "`"$Chatty`" guard lock --yes"
if ((Get-FileHash $locked).Hash -ne $agreed) { throw 'another program was locked' }
if (@(Get-ChildItem -Force (Split-Path $locked)).Count -ne 1) { throw 'something was left next to it' }
Ordinary 'guard' "`"$locked`" guard"
if ((Get-Content -Raw (Join-Path $work 'guard.txt')) -notmatch 'Program file: locked') { throw 'it does not say that it is locked' }
Ordinary 'undo' "`"$locked`" guard lock --undo --yes"
if (Test-Path $locked) { throw 'it is still locked' }
'ok'
