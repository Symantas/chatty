# Install Chatty for you on Windows, or upgrade it: install.bat runs this.
#
#   install.ps1           the ready-made chatty.exe: the one next to this file
#                         (in a release archive), else the latest release,
#                         checked against its SHA-256; if there is none, build
#                         from source
#   install.ps1 -Source   always build from source (needs Rust)
#
# Everything goes into %LOCALAPPDATA%\chatty: chatty.exe in bin\, which is
# added to your own PATH, and a source build in build\ (built with Rust's
# cargo, using exactly the dependency versions and checksums in Cargo.lock).
# Nothing outside your user profile is touched; no administrator rights needed.
# (Plain ASCII on purpose: Windows PowerShell 5.1 reads this file in the ANSI code page.)
param([switch]$Source)

$Repo = 'Symantas/chatty'
$Target = 'x86_64-pc-windows-msvc' # Windows on ARM runs it too

function Fail([string]$message) {
    Write-Host "error: $message" -ForegroundColor Red
    exit 1
}

$here = $PSScriptRoot
$data = Join-Path $env:LOCALAPPDATA 'chatty'
$build = Join-Path $data 'build'
$bin = Join-Path $data 'bin'
New-Item -ItemType Directory -Force -Path $data, $bin | Out-Null
$command = Join-Path $bin 'chatty.exe'
$new = Join-Path $data 'chatty.exe.new'

# The latest release's chatty.exe, into $new, checked against the release's SHA256SUMS.
# Returns $false if there is none (or no network).
function Download {
    $name = "chatty-$Target"
    $base = "https://github.com/$Repo/releases/latest/download"
    $work = Join-Path $data ".download-$PID"
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue' # otherwise Windows PowerShell 5.1 downloads very slowly
        $zip = Join-Path $work "$name.zip"
        $sums = Join-Path $work 'SHA256SUMS'
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$name.zip" -OutFile $zip
            Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums
        } catch {
            return $false
        }
        $expected = $null
        foreach ($line in Get-Content $sums) {
            $fields = $line -split '\s+'
            if ($fields.Count -ge 2 -and $fields[1].TrimStart('*') -eq "$name.zip") { $expected = $fields[0] }
        }
        $actual = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash
        if (-not $expected -or $expected -ne $actual) { # -ne ignores case, as hex digits may differ in it
            Fail "the download of $name.zip does not match its SHA-256 checksum: not installed. Try again later, or build from source with: install.bat /source"
        }
        Expand-Archive -Force -Path $zip -DestinationPath $work
        Copy-Item -Force -Path (Join-Path $work "$name\chatty.exe") -Destination $new -ErrorAction Stop
        return $true
    } finally {
        Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    }
}

function Build {
    if (-not $here -or -not (Test-Path (Join-Path $here 'Cargo.toml'))) {
        Fail ("there is no ready-made Chatty to download, and no source code next to install.ps1. " +
              "Download the source (https://github.com/$Repo, Code, Download ZIP), unpack it, and run install.bat in it.")
    }
    # cargo: the one in $env:CARGO (as with install.sh), on PATH, or where rustup puts it
    # (a terminal opened before Rust was installed does not have it on PATH yet).
    $cargo = $null
    if ($env:CARGO) { $cargo = $env:CARGO }
    elseif (Get-Command cargo -ErrorAction SilentlyContinue) { $cargo = 'cargo' }
    else {
        $rustup = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
        if (Test-Path $rustup) { $cargo = $rustup }
    }
    if (-not $cargo) {
        Fail ("there is no ready-made Chatty to download, so it is built with Rust, and 'cargo' was not found. " +
              "Install Rust from https://rustup.rs (run rustup-init.exe and accept what it offers, the Visual Studio " +
              "C++ build tools included), then run install.bat again.")
    }
    $version = & $cargo --version 2>$null
    if ($LASTEXITCODE -ne 0) { Fail "'$cargo --version' failed: is Rust installed correctly? Try 'rustup update'." }
    Write-Host "Building Chatty with $version (the first time takes a few minutes) ..."

    # NASM, which assembles parts of the TLS library where it is installed, fails on a folder
    # whose name has letters beyond ASCII (as in C:\Users\Sarunas with its Lithuanian letters).
    # There, hide it from this build: the library's ready-made objects, assembled from the same
    # source, are used instead, as on every computer without NASM.
    if ($build -match '[^\x00-\x7F]') {
        $env:Path = (($env:Path -split ';') | Where-Object { $_ -and -not (Test-Path (Join-Path $_ 'nasm.exe')) }) -join ';'
    }

    # Cargo.lock pins every dependency and its checksum: a tampered download is refused.
    $env:CARGO_TARGET_DIR = $build
    & $cargo build --release --locked --manifest-path (Join-Path $here 'Cargo.toml')
    if ($LASTEXITCODE -ne 0) {
        Fail ("the build failed (see above). Chatty needs Rust 1.89 or newer ('rustup update' upgrades it) " +
              "and the Visual Studio C++ build tools, which rustup-init.exe offers to install.")
    }
    Copy-Item -Force -Path (Join-Path $build 'release\chatty.exe') -Destination $new
}

if (-not $Source -and $here -and (Test-Path (Join-Path $here 'chatty.exe')) -and -not (Test-Path (Join-Path $here 'Cargo.toml'))) {
    Write-Host "Installing the ready-made Chatty from $here ..."
    Copy-Item -Force -Path (Join-Path $here 'chatty.exe') -Destination $new
} else {
    $downloaded = $false
    if (-not $Source) {
        Write-Host 'Downloading the latest Chatty ...'
        $downloaded = Download
        if ($downloaded) { Write-Host 'Downloaded and checked.' } else { Write-Host 'No ready-made Chatty to download.' }
    }
    if (-not $downloaded) { Build }
}

try {
    Move-Item -Force -Path $new -Destination $command -ErrorAction Stop
} catch {
    Remove-Item -Force $new -ErrorAction SilentlyContinue
    Fail "could not put chatty.exe into $bin. If Chatty is running, close it and try again."
}
# Chatty 0.1 (in Python) kept its environment here; chatty.exe replaces it.
$venv = Join-Path $data 'venv'
if (Test-Path $venv) { Remove-Item -Recurse -Force $venv -ErrorAction SilentlyContinue }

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
