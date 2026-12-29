# Install Chatty for you on Windows, or upgrade it, in one command. In PowerShell:
#
#   irm https://raw.githubusercontent.com/Symantas/chatty/main/install.ps1 | iex
#
# or double-click install.bat in a release archive or the source code.
#
# It gets the ready-made chatty.exe: the one next to this file (in a release
# archive), else the latest release, downloaded and checked against the
# release's SHA-256 checksums. Without one it stops and says so. With -Source,
# it builds Chatty instead, from the source next to this file or the newest,
# downloaded, which needs Rust. Then it puts chatty.exe on your PATH and in your
# Start menu and, the first time, opens Chatty. It never replaces Chatty with an older
# version unless you ask. A locked Chatty ('chatty guard on') upgrades itself, with
# your permission: it asks GitHub which SHA-256 the new program must have, and puts it
# in its place. The new one is not run from your folders, where another program
# could have changed it.
#
#   install.ps1 -Source    build from source
#   install.ps1 -NoSetup   do not start Chatty afterwards
#   install.ps1 -AllowOlder   replace Chatty even with an older version
#   install.ps1 -AllowElsewhere   replace a locked Chatty even with a program that is not one
#                                 of its releases on GitHub (also: when it can't ask GitHub)
#   install.ps1 -AllowAdmin   install even from an administrator's window
#
# $env:CHATTY_VERSION = 'v0.3.0' installs that release instead of the latest.
# For a private copy of the repository, log in with GitHub's gh command first
# (gh auth login): downloads then go through it.
#
# Everything goes into %LOCALAPPDATA%\chatty: chatty.exe in bin\, which is
# added to your own PATH, and a source build in build\ (built with Rust's
# cargo, using exactly the dependency versions and checksums in Cargo.lock).
# The entry in the Start menu is Chatty.lnk, in your own part of it.
# Nothing outside your user profile is touched; no administrator rights needed.
# (Plain ASCII on purpose: Windows PowerShell 5.1 reads this file in the ANSI code page.)
param([switch]$Source, [switch]$NoSetup, [switch]$AllowOlder, [switch]$AllowElsewhere, [switch]$AllowAdmin)

# Piped into iex, this has the settings of your PowerShell: with SilentlyContinue, 'throw' would not stop it.
$ErrorActionPreference = 'Continue'

$Repo = if ($env:CHATTY_REPO) { $env:CHATTY_REPO } else { 'Symantas/chatty' }
$Target = 'x86_64-pc-windows-msvc' # Windows on ARM runs it too
$Version = if ($env:CHATTY_VERSION) { $env:CHATTY_VERSION } else { 'latest' }
# Piped into iex, this runs in your own PowerShell: 'exit' would close it.
$Piped = -not $PSCommandPath

function Fail([string]$message) {
    Write-Host "error: $message" -ForegroundColor Red
    if ($Piped) { throw "Chatty was not installed" } else { exit 1 }
}

function Say([string]$message) { Write-Host "chatty: $message" }

# Chatty is installed for one user, and needs no administrator rights.
$admin = $false
try {
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    $admin = $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }
if ($admin -and -not $AllowAdmin) {
    Fail ("this window has administrator rights, which Chatty does not need: run this again in an ordinary one. " +
          "If all your windows have them, download install.ps1 and add -AllowAdmin (install.bat /admin)")
}

if ($Version -eq 'latest') { $ReleaseUrl = "https://github.com/$Repo/releases/latest/download" }
elseif ($Version -match '^v[0-9]') { $ReleaseUrl = "https://github.com/$Repo/releases/download/$Version" }
else { Fail 'CHATTY_VERSION must be a release tag such as v0.3.0' }
if ($env:CHATTY_RELEASE_URL) { $ReleaseUrl = $env:CHATTY_RELEASE_URL } # for a mirror, or for testing

$here = $PSScriptRoot
$data = Join-Path $env:LOCALAPPDATA 'chatty'
$build = Join-Path $data 'build'
$bin = Join-Path $data 'bin'
$work = Join-Path $data ".install-$PID"
New-Item -ItemType Directory -Force -Path $data, $bin, $work | Out-Null
$command = Join-Path $bin 'chatty.exe'
$new = Join-Path $work 'chatty.exe'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue' # otherwise Windows PowerShell 5.1 downloads very slowly

# gh, if it is installed and logged in: it can download from a private repository too.
# (It says that it is logged in even when GitHub no longer accepts the login. So where
# it fails, the ordinary download still gets its turn.)
function UseGh {
    if ($env:CHATTY_RELEASE_URL -or -not (Get-Command gh -ErrorAction SilentlyContinue)) { return $false }
    gh auth token *> $null
    return ($LASTEXITCODE -eq 0)
}

# The version written in a chatty.exe, such as 0.8.0 ($null before that): read, not run.
function WrittenVersion([string]$program) {
    $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($program))
    if ($text -cmatch 'chatty-version=([0-9]+\.[0-9]+\.[0-9]+);') { return [version]$Matches[1] }
    return $null
}

# The version of a chatty.exe that may be run ($null if it does not say).
function VersionOf([string]$program) {
    $said = WrittenVersion $program
    if ($said) { return $said }
    try { $said = @(& $program --version 2>$null)[0] } catch { } # (all of it, so that the program has ended)
    if ("$said" -match '^chatty ([0-9]+\.[0-9]+\.[0-9]+)\s*$') { return [version]$Matches[1] }
    return $null
}

# What a SHA256SUMS has for a file.
function Listed($sums, [string]$file) {
    foreach ($line in $sums) {
        $fields = $line -split '\s+'
        if ($fields.Count -ge 2 -and $fields[1].TrimStart('*') -eq $file) { return $fields[0] }
    }
    return $null
}

# The release's chatty.exe, into $new, checked against the release's SHA256SUMS, and what
# its SHA-256 must be into $programSum. The list stays in this script, never in a file.
# Returns $false if it cannot be downloaded.
function Download {
    $name = "chatty-$Target"
    $zip = Join-Path $work "$name.zip"
    $sums = @()
    $downloaded = $false
    if (UseGh) {
        $tag = @()
        if ($Version -ne 'latest') { $tag = @($Version) }
        gh release download @tag --repo $Repo --dir $work --pattern "$name.zip" *> $null
        if ($LASTEXITCODE -eq 0) {
            $sums = @(gh release download @tag --repo $Repo --pattern SHA256SUMS --output - 2>$null)
            $downloaded = ($LASTEXITCODE -eq 0)
        }
    }
    if (-not $downloaded) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseUrl/$name.zip" -OutFile $zip
            $content = (Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseUrl/SHA256SUMS").Content
            if ($content -is [byte[]]) { $content = [Text.Encoding]::ASCII.GetString($content) }
            $sums = $content -split "`n"
        } catch {
            return $false
        }
    }
    $expected = Listed $sums "$name.zip"
    $actual = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash
    if (-not $expected -or $expected -ne $actual) { # -ne ignores case, as hex digits may differ in it
        Fail "the download of $name.zip does not match its SHA-256 checksum: not installed. Try again later, or build from source with: install.bat /source"
    }
    Expand-Archive -Force -Path $zip -DestinationPath $work
    Copy-Item -Force -Path (Join-Path $work "$name\chatty.exe") -Destination $new -ErrorAction Stop
    $script:programSum = Listed $sums "$name/chatty.exe"
    if ($programSum -and $programSum -ne (Get-FileHash -Algorithm SHA256 -Path $new).Hash) {
        Fail "the program in $name.zip does not match its SHA-256 checksum: not installed"
    }
    return $true
}

# The source code: the one next to this file, or downloaded.
function SourceDir {
    if ($here -and (Test-Path (Join-Path $here 'Cargo.toml'))) { return $here }
    $ref = if ($Version -eq 'latest') { 'refs/heads/main' } else { "refs/tags/$Version" }
    $zip = Join-Path $work 'source.zip'
    Say 'downloading the source code ...'
    $downloaded = $false
    if (UseGh) {
        $token = gh auth token
        try {
            Invoke-WebRequest -UseBasicParsing -Headers @{ Authorization = "Bearer $token" } -Uri "https://api.github.com/repos/$Repo/zipball/$ref" -OutFile $zip
            $downloaded = $true
        } catch {
            $downloaded = $false
        }
    }
    if (-not $downloaded) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "https://codeload.github.com/$Repo/zip/$ref" -OutFile $zip
        } catch {
            Fail "could not download the source code of $Repo (for a private repository, log in with 'gh auth login' first)"
        }
    }
    $unpacked = Join-Path $work 'source'
    Expand-Archive -Force -Path $zip -DestinationPath $unpacked
    return (Get-ChildItem -Directory $unpacked | Select-Object -First 1).FullName
}

function Build {
    $src = SourceDir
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
        Fail ("a build from source needs Rust, and 'cargo' was not found. " +
              "Install Rust from https://rustup.rs (run rustup-init.exe and accept what it offers, the Visual Studio " +
              "C++ build tools included), then run this again.")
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
    # In the folder of the source code, as only there cargo finds .cargo\config.toml, which
    # makes a chatty.exe that needs nothing else installed.
    $env:CARGO_TARGET_DIR = $build
    Push-Location $src
    try { & $cargo build --release --locked } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) {
        Fail ("the build failed (see above). Chatty needs Rust 1.89 or newer ('rustup update' upgrades it) " +
              "and the Visual Studio C++ build tools, which rustup-init.exe offers to install.")
    }
    Copy-Item -Force -Path (Join-Path $build 'release\chatty.exe') -Destination $new
}

$finished = $false
$programSum = $null
# Locked ('chatty guard on'): the locked program is the one that starts.
# (Not $env:ProgramFiles, which your other programs can change.)
$locked = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Chatty\chatty.exe'
$isLocked = Test-Path $locked
$upgradesItself = $false
# Any program of yours can set these two, and the checksums come from there too.
$elsewhere = $null
if ($env:CHATTY_REPO) { $elsewhere = "the variable CHATTY_REPO has this install the Chatty of $env:CHATTY_REPO" }
if ($env:CHATTY_RELEASE_URL) { $elsewhere = "the variable CHATTY_RELEASE_URL has this install the Chatty from $env:CHATTY_RELEASE_URL" }
if ($elsewhere) {
    if ($isLocked -and -not $AllowElsewhere) {
        Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
        Fail "$elsewhere, in place of your locked one. If you did not set that, unset it. If you did, add -AllowElsewhere (install.bat /elsewhere)"
    }
    Say "warning: $elsewhere. If you did not set that, stop this and unset it"
}
if ($isLocked) {
    try { & $locked guard upgrade --help *> $null; $upgradesItself = ($LASTEXITCODE -eq 0) } catch { }
}
try {
    if (-not $Source -and $here -and (Test-Path (Join-Path $here 'chatty.exe')) -and -not (Test-Path (Join-Path $here 'Cargo.toml'))) {
        Say "installing the ready-made Chatty from $here"
        Copy-Item -Force -Path (Join-Path $here 'chatty.exe') -Destination $new
    } elseif ($Source) {
        Build
    } else {
        Say "downloading Chatty ($Version) ..."
        # Never build without being asked: that runs newer code than any release.
        if (-not (Download)) {
            Fail ("could not download Chatty: nothing was installed. Check your internet connection (or $ReleaseUrl), " +
                  "then run this again. To build Chatty from its newest source code instead, which needs Rust, " +
                  "download the source code from https://github.com/$Repo and run: install.bat /source")
        }
        Say 'downloaded, and its checksum matches'
    }
    if (-not $programSum) { $programSum = (Get-FileHash -Algorithm SHA256 -Path $new).Hash }
    if ($isLocked) {
        $newVersion = WrittenVersion $new # not run: it is in your folder
        if (-not $newVersion -and -not $AllowOlder) {
            Fail 'the new program does not say its version, so it may be older than yours: not installed. If you do want it, add -AllowOlder (install.bat /older)'
        }
    } else {
        $runs = $false
        try { & $new --version *> $null; $runs = ($LASTEXITCODE -eq 0) } catch { }
        if (-not $runs) { Fail 'the program does not run on this computer' }
        $newVersion = VersionOf $new
    }
    foreach ($program in $command, $locked) {
        if ($AllowOlder -or -not (Test-Path $program)) { continue }
        $installed = VersionOf $program
        if (-not $installed) { Say "the Chatty in $program does not say its version, so this may be an older one: $newVersion" }
        if ($installed -and $newVersion -lt $installed) {
            Fail "this is Chatty $newVersion, older than the $installed you have: not installed. If you do want the older one, add -AllowOlder (install.bat /older)"
        }
    }
    $moved = $false
    if ($upgradesItself) {
        $allowed = @()
        if ($AllowElsewhere -or $Source) { $allowed += '--allow-elsewhere' } # (what you built here is in no release)
        if ($AllowOlder) { $allowed += '--allow-older' }
        & $locked guard upgrade @allowed $new $programSum
        if ($LASTEXITCODE -ne 0) { Fail 'the locked Chatty is still the old version (see above). If Chatty is running, close it and try again.' }
        $moved = $true
    }
    for ($try = 1; -not $moved -and $try -le 10; $try++) { # Windows can hold a program for a moment after it ends
        try { Move-Item -Force -Path $new -Destination $command -ErrorAction Stop; $moved = $true } catch { Start-Sleep -Milliseconds 300 }
    }
    if (-not $moved) { Fail "could not put chatty.exe into $bin. If Chatty is running, close it and try again." }
    $finished = $true
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
# PowerShell shows an unexpected error, leaves the block above and goes on here.
if (-not $finished) { Fail 'Chatty was not installed (see the error above)' }
if ($upgradesItself) {
    $command = $locked
    $bin = Split-Path $locked
} elseif ($isLocked) {
    Say "your locked Chatty is from before 0.8 and can't upgrade itself. To lock this one in its place, close Chatty and run once: & '$command' guard lock"
}
# Chatty 0.1 (in Python) kept its environment here; chatty.exe replaces it.
$venv = Join-Path $data 'venv'
if (Test-Path $venv) { Remove-Item -Recurse -Force $venv -ErrorAction SilentlyContinue }
Say "installed $(& $command --version) as $command"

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

# This window too: chatty works here at once.
if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -eq $bin })) { $env:Path = "$env:Path;$bin" }

# Its entry in your Start menu, which opens Chatty's window (as src/install.rs makes it).
$entry = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Chatty.lnk'
$hasEntry = $false
try {
    New-Item -ItemType Directory -Force -Path (Split-Path $entry) -ErrorAction Stop | Out-Null
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($entry)
    $link.TargetPath = if ($isLocked) { $locked } else { $command }
    $link.Description = 'Private chat for you and a few friends'
    # Before Windows 11 24H2, Windows opens a console that Chatty can only leave: minimized, so it doesn't flash up.
    $link.WindowStyle = if ([Environment]::OSVersion.Version.Build -ge 26100) { 1 } else { 7 }
    $link.Save()
    $hasEntry = $true
} catch {
    Say "could not add Chatty to your Start menu ($_). Start it with: chatty"
}

# The first time, and not for a script: open Chatty right away.
$chattyHome = if ($env:CHATTY_HOME) { $env:CHATTY_HOME } else { Join-Path $env:USERPROFILE '.chatty' }
$console = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
if (-not $NoSetup -and $console -and -not (Test-Path (Join-Path $chattyHome 'identity.key'))) {
    Write-Host ''
    Write-Host 'Done. Chatty opens now. From then on, open it from your Start menu.' -ForegroundColor Green
    # (from its entry, it is on its own: closing this window doesn't close it)
    if ($hasEntry) { Start-Process -FilePath $entry } else { & $command }
} else {
    Write-Host ''
    Write-Host 'Done. Open Chatty from your Start menu, or type chatty (in a terminal window opened before now: close it and open a new one).' -ForegroundColor Green
}
if (-not $Piped) { exit 0 }
