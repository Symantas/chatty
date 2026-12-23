# 'chatty guard lock' and '--undo' from a program without administrator rights, as you would
# start it. GitHub's machines let Windows give those rights without asking anyone, so all but
# the click is tested: Chatty asks Windows, and the part that runs as administrator does its work.
# (Their own user always has all rights, so this makes another one.)
param([Parameter(Mandatory)] [string] $Chatty)
$ErrorActionPreference = 'Stop'
$locked = Join-Path $env:ProgramFiles 'Chatty\chatty.exe'
if (Test-Path $locked) { throw "$locked is there already" }
$user = 'chatty-test'
$password = 'Aa1!' + [guid]::NewGuid()
New-LocalUser -Name $user -Password (ConvertTo-SecureString $password -AsPlainText -Force) | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user # an administrator, who still has to be asked
$work = Join-Path $env:PUBLIC 'chatty-test'
New-Item -ItemType Directory -Path $work | Out-Null
$program = Join-Path $work 'chatty.exe'
Copy-Item $Chatty $program
$agreed = (Get-FileHash $program).Hash

# Run a command as that user, with the rights of an ordinary program, and give back what it said.
function Ordinary($name, $command) {
  $script = Join-Path $work "$name.cmd"
  $said = Join-Path $work "$name.txt"
  Set-Content -Path $script -Value '@echo off', 'set CHATTY_NO_KEYRING=1', 'whoami /groups | findstr S-1-16-', $command, 'echo exit code %ERRORLEVEL%'
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/d /c `"`"$script`" >`"$said`" 2>&1`""
  Register-ScheduledTask -TaskName "chatty-$name" -Action $action -User "$env:COMPUTERNAME\$user" -Password $password -RunLevel Limited | Out-Null
  Start-ScheduledTask -TaskName "chatty-$name"
  $text = ''
  for ($try = 0; $try -lt 60 -and $text -notmatch 'exit code \d'; $try++) {
    Start-Sleep -Seconds 1
    if (Test-Path $said) { $text = [string](Get-Content -Raw $said) }
  }
  Unregister-ScheduledTask -TaskName "chatty-$name" -Confirm:$false
  Write-Host "--- $name`n$text"
  if ($text -notmatch 'S-1-16-8192') { throw "$name did not run as an ordinary program" }
  if ($text -notmatch 'exit code 0') { throw "$name failed" }
  $text
}

$text = Ordinary 'lock' "`"$program`" guard lock --yes"
if ($text -notmatch 'Windows asks you now') { throw 'it did not ask Windows' }
if ((Get-FileHash $locked).Hash -ne $agreed) { throw 'another program was locked' }
if (@(Get-ChildItem -Force (Split-Path $locked)).Count -ne 1) { throw 'something was left next to it' }
$text = Ordinary 'guard' "`"$locked`" guard"
if ($text -notmatch 'Program file: locked') { throw 'it does not say that it is locked' }
if ($text -notmatch 'could not be looked into') { throw 'it does not say what it could not look into' }
Ordinary 'undo' "`"$locked`" guard lock --undo --yes" | Out-Null
if (Test-Path $locked) { throw 'it is still locked' }
Remove-LocalUser -Name $user
