# 'chatty guard lock' and '--undo' from a program without administrator rights, as you would
# start it. GitHub's machines let Windows give those rights without asking anyone, so all but
# the click is tested: Chatty asks Windows, and the part that runs as administrator does its work.
# (Their own user always has all rights, so this makes another one.)
param([Parameter(Mandatory)] [string] $Chatty)
$ErrorActionPreference = 'Stop'
$locked = Join-Path $env:ProgramFiles 'Chatty\chatty.exe'
if (Test-Path $locked) { throw "$locked is there already" }
$user = 'chatty-test'
$password = ConvertTo-SecureString "Aa1!$([guid]::NewGuid())" -AsPlainText -Force
$credential = [pscredential]::new("$env:COMPUTERNAME\$user", $password)
New-LocalUser -Name $user -Password $password | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user # an administrator, who still has to be asked
$work = Join-Path $env:PUBLIC 'chatty-test'
New-Item -ItemType Directory -Path $work | Out-Null
icacls $work /grant "${user}:(OI)(CI)M" | Out-Null
$program = Join-Path $work 'chatty.exe'
Copy-Item $Chatty $program
$agreed = (Get-FileHash $program).Hash

# Run a command as that user, with the rights of an ordinary program, and give back what it said.
function Ordinary($name, $command) {
  $script = Join-Path $work "$name.cmd"
  $said = Join-Path $work "$name.txt"
  $own = "$env:SystemDrive\Users\$user"
  Set-Content -Path $script -Value @(
    '@echo off'
    'set CHATTY_NO_KEYRING=1'
    "set USERPROFILE=$own"
    "set APPDATA=$own\AppData\Roaming"
    "set LOCALAPPDATA=$own\AppData\Local"
    "set TEMP=$own\AppData\Local\Temp"
    "set TMP=$own\AppData\Local\Temp"
    'whoami /groups | findstr S-1-16-'
    $command
    'echo exit code %ERRORLEVEL%'
  )
  # (A scheduled task would have all rights of an administrator, even with RunLevel Limited.)
  $process = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/d /c `"`"$script`" >`"$said`" 2>&1`"" `
    -Credential $credential -LoadUserProfile -WorkingDirectory $work -PassThru
  if (-not $process.WaitForExit(60000)) { $process.Kill($true) }
  $text = [string](Get-Content -Raw $said)
  Write-Host "--- $name`n$text"
  if ($text -notmatch 'S-1-16-8192') { throw "$name did not run as an ordinary program" }
  if ($text -notmatch 'exit code 0') { throw "$name failed" }
  $text
}

$text = Ordinary 'lock' "`"$program`" guard lock --yes"
if ($text -notmatch 'Windows asks you now') { throw 'it did not ask Windows' }
if ((Get-FileHash $locked).Hash -ne $agreed) { throw 'another program was locked' }
# (removed.exe: from an --undo before, until the computer starts again)
$left = @(Get-ChildItem -Force (Split-Path $locked) | Where-Object Name -NotIn 'chatty.exe', 'removed.exe')
if ($left) { throw "left next to it: $left" }
$text = Ordinary 'guard' "`"$locked`" guard"
if ($text -notmatch 'Program file: locked') { throw 'it does not say that it is locked' }
if ($text -notmatch 'could not be looked into') { throw 'it does not say what it could not look into' }
Ordinary 'undo' "`"$locked`" guard lock --undo --yes" | Out-Null
if (Test-Path $locked) { throw 'it is still locked' }
Remove-LocalUser -Name $user
