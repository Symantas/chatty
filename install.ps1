# Install Chatty for you on Windows, or upgrade it: install.bat runs this.
#
# Everything goes into %LOCALAPPDATA%\chatty: Python's environment for Chatty
# in venv\, and the chatty command in bin\, which is added to your own PATH.
# Nothing outside your user profile is touched; no administrator rights needed.
# (Plain ASCII on purpose: Windows PowerShell 5.1 reads this file in the ANSI code page.)

function Fail([string]$message) {
    Write-Host "error: $message" -ForegroundColor Red
    exit 1
}

# Python 3.10 or newer: the py launcher (python.org installs it), else python;
# or the one in $env:PYTHON, as with install.sh. The 'python' that Windows has
# before Python is installed only points to the Microsoft Store, and fails here.
$candidates = @()  # each one a command and its arguments
if ($env:PYTHON) { $candidates += ,@($env:PYTHON) } else { $candidates += ,@('py', '-3'); $candidates += ,@('python') }
$found = $null
$unusable = $null  # the first one found, if none will do
foreach ($candidate in $candidates) {
    $exe = $candidate[0]
    $arguments = @($candidate | Select-Object -Skip 1)
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    $answer = & $exe @arguments -c 'import sys, sysconfig; print(sys.version.split()[0], sysconfig.get_platform())' 2>$null
    if ($LASTEXITCODE -ne 0 -or "$answer" -notmatch '^((\d+)\.(\d+)\S*) (\S+)$') { continue }
    $python = @{ Exe = $exe; Arguments = $arguments; Name = $candidate -join ' '; Version = $Matches[1];
                 New = [int]$Matches[2] -gt 3 -or ([int]$Matches[2] -eq 3 -and [int]$Matches[3] -ge 10);
                 Platform = $Matches[4] }
    # Chatty's cryptography is pinned as ready-made packages for 64-bit (x64) Windows only.
    if ($python.New -and $python.Platform -eq 'win-amd64') { $found = $python; break }
    if (-not $unusable) { $unusable = $python }
}
if (-not $found) {
    $only = ''  # PYTHON may be set for other programs (node-gyp, say), to an old or missing Python
    if ($env:PYTHON) {
        $only = (" (install.bat looked only at '$env:PYTHON', as the PYTHON environment variable says. To let " +
                 "it find Python itself, run  set PYTHON=  in a Command Prompt, then install.bat there.)")
    }
    if (-not $unusable) {
        Fail ("Chatty needs Python 3.10 or newer, and none was found. Install it from " +
              "https://www.python.org/downloads/ (the standard options are right), then run install.bat again.$only")
    }
    if (-not $unusable.New) {
        Fail ("Chatty needs Python 3.10 or newer; '$($unusable.Name)' is Python $($unusable.Version). Install a " +
              "newer one from https://www.python.org/downloads/, then run install.bat again.$only")
    }
    Fail ("Chatty needs the 64-bit (x64) Python for Windows; '$($unusable.Name)' is for $($unusable.Platform). " +
          "Install 'Windows installer (64-bit)' from https://www.python.org/downloads/windows/.$only")
}

$here = $PSScriptRoot
$data = Join-Path $env:LOCALAPPDATA 'chatty'
$venv = Join-Path $data 'venv'
$bin = Join-Path $data 'bin'
Write-Host "Installing Chatty into $venv with Python $($found.Version) ..."
New-Item -ItemType Directory -Force -Path $data, $bin | Out-Null

# --clear: an upgrade starts from a fresh environment with exactly the pinned packages.
$exe, $arguments = $found.Exe, $found.Arguments
& $exe @arguments -m venv --clear $venv
if ($LASTEXITCODE -ne 0) {
    Fail "could not create a Python environment in $venv. If Chatty is running, close it and try again."
}
$python = Join-Path $venv 'Scripts\python.exe'
if (-not (Test-Path $python)) {  # the Microsoft Store's Python writes into a private copy of AppData
    Fail ("the Python environment is not where it was made ($venv). With Python from the Microsoft Store, " +
          "install Python from https://www.python.org/downloads/ instead.")
}

# Every dependency must match a hash in the lock file, so a tampered download is refused.
& $python -m pip --disable-pip-version-check --quiet install --require-hashes -r (Join-Path $here 'requirements.lock')
if ($LASTEXITCODE -ne 0) { Fail "could not install Chatty's dependencies (see above)." }

# Build Chatty with the pinned setuptools just installed, not a freshly downloaded one,
# from a clean copy: nothing is written into (or reused from) this folder.
$source = Join-Path ([IO.Path]::GetTempPath()) ('chatty-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $source | Out-Null
Copy-Item -Recurse -Path (Join-Path $here 'chatty'), (Join-Path $here 'pyproject.toml'), (Join-Path $here 'README.md') -Destination $source
& $python -m pip --disable-pip-version-check --quiet install --no-deps --no-build-isolation --no-warn-script-location $source
$built = $LASTEXITCODE -eq 0
Remove-Item -Recurse -Force $source
if (-not $built) { Fail "could not install Chatty (see above)." }

# The chatty command, alone in a folder of its own (the environment's Scripts folder
# also has a python.exe, which must not stand in for yours). The launcher pip made
# names the environment's python.exe in full, so a copy works from anywhere.
$command = Join-Path $bin 'chatty.exe'
try {
    Copy-Item -Force -Path (Join-Path $venv 'Scripts\chatty.exe') -Destination $command -ErrorAction Stop
    # chatty-relay: this computer as the always-on relay.
    Copy-Item -Force -Path (Join-Path $venv 'Scripts\chatty-relay.exe') -Destination (Join-Path $bin 'chatty-relay.exe') -ErrorAction Stop
} catch {
    Fail "could not copy chatty.exe and chatty-relay.exe into $bin. If Chatty is running, close it and try again."
}

# Put that folder on your own PATH, once: in the registry, as Windows' own settings
# do, keeping the kind of value (%VARIABLES% in it are expanded when used). setx
# would cut a long PATH at 1024 characters.
try {
    $environment = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    $userPath = $environment.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $entries = @($userPath -split ';' | Where-Object { $_ })
    $onPath = $entries | Where-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -eq $bin }
    if (-not $onPath) {
        $environment.SetValue('Path', (($entries + $bin) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
        # Tell Windows, so that terminals opened from now on see it: setting (and removing)
        # a variable of your own with .NET sends the "environment changed" message.
        [Environment]::SetEnvironmentVariable('CHATTY_PATH_CHANGED', '1', 'User')
        [Environment]::SetEnvironmentVariable('CHATTY_PATH_CHANGED', $null, 'User')
    }
    $environment.Close()
} catch {
    Fail "could not add $bin to your PATH ($_). Chatty is installed: start it with $command"
}

Write-Host "Installed: $command"
Write-Host ''
Write-Host 'Done. Open a new terminal window (Command Prompt or PowerShell) and type: chatty' -ForegroundColor Green
Write-Host "(Terminal windows that are open already do not know it yet; there it is $command)"
exit 0
