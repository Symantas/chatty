# Install Chatty for you on Windows, or upgrade it, in one command. In PowerShell:
#
#   irm https://raw.githubusercontent.com/Symantas/chatty/main/install.ps1 | iex
#
# or double-click install.bat in a release archive or the source code.
#
# It gets the ready-made chatty.exe: the one next to this file (in a release
# archive), else the latest release, downloaded and checked: the list of its
# SHA-256 checksums must be signed with Chatty's key, which is not on GitHub.
# Without one it stops and says so. With -Source,
# it builds Chatty instead, from the source next to this file or the newest,
# downloaded, which needs Rust. Then it puts chatty.exe on your PATH and, the
# first time, starts Chatty's setup. It never replaces Chatty with an older
# version unless you ask, and leaves a copy of itself in %LOCALAPPDATA%\chatty:
# upgrade with that one, as it already has the key to check the next release with.
#
#   install.ps1 -Source    build from source
#   install.ps1 -NoSetup   do not start Chatty afterwards
#   install.ps1 -AllowOlder   replace Chatty even with an older version
#   install.ps1 -AllowAdmin   install even from an administrator's window
#
# $env:CHATTY_VERSION = 'v0.3.0' installs that release instead of the latest.
# For a private copy of the repository, log in with GitHub's gh command first
# (gh auth login): downloads then go through it.
#
# Everything goes into %LOCALAPPDATA%\chatty: chatty.exe in bin\, which is
# added to your own PATH, and a source build in build\ (built with Rust's
# cargo, using exactly the dependency versions and checksums in Cargo.lock).
# Nothing outside your user profile is touched; no administrator rights needed.
# (Plain ASCII on purpose: Windows PowerShell 5.1 reads this file in the ANSI code page.)
param([switch]$Source, [switch]$NoSetup, [switch]$AllowOlder, [switch]$AllowAdmin)

# Piped into iex, this has the settings of your PowerShell: with SilentlyContinue, 'throw' would not stop it.
$ErrorActionPreference = 'Continue'

# The public half of the key that signs releases (RSA, 4096 bits), the same as in
# install.sh. The private half is kept offline: see "Checks and releases" in
# docs/development.md. While this is empty, no signed release can be installed.
$SigningKey = ''

# The last release from before they were signed, known by the SHA-256 of its SHA256SUMS
# (GitHub lets nobody change it any more). Remove it once a signed release is out.
$Unsigned = 'v0.4.2'
$UnsignedSums = 'd69427177c42db23565f458b846cf3580287d9b73286739a50a68edda14efa71'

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

# The version that a chatty.exe says it is, such as 0.4.2 ($null if it does not say).
function VersionOf([string]$program) {
    $said = $null
    try { $said = @(& $program --version 2>$null)[0] } catch { } # (all of it, so that the program has ended)
    if ("$said" -match '^chatty ([0-9]+\.[0-9]+\.[0-9]+)\s*$') { return [version]$Matches[1] }
    return $null
}

# Whether $signature is that of $file by $SigningKey. Windows has no openssl, but .NET
# checks such signatures. It wants the key's two numbers, which are always at these
# places in an RSA key of 4096 bits written this way.
function Signed([string]$file, [string]$signature) {
    try {
        $der = [Convert]::FromBase64String($SigningKey)
        if ($der.Length -ne 550) { return $false }
        $numbers = New-Object Security.Cryptography.RSAParameters
        $numbers.Modulus = [byte[]]$der[33..544]
        $numbers.Exponent = [byte[]]$der[547..549]
        $rsa = [Security.Cryptography.RSA]::Create()
        $rsa.ImportParameters($numbers)
        return $rsa.VerifyData([IO.File]::ReadAllBytes($file), [IO.File]::ReadAllBytes($signature),
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } catch {
        return $false
    }
}

# Stops unless the SHA256SUMS in $sums is signed with Chatty's key. Returns the version it is
# for, which is in its first line, so that an older list can't pass for the latest.
function CheckSums([string]$sums) {
    if ((Get-FileHash -Algorithm SHA256 -Path $sums).Hash -eq $UnsignedSums) { return $Unsigned }
    if (-not $SigningKey) { Fail 'this installer is too old, or unfinished: it has no key to check that release with. Nothing was installed' }
    if (-not (Test-Path "$sums.sig")) {
        Fail "the release's signature could not be downloaded: not installed. Try again later; if it stays so, the release is not genuine"
    }
    if ((Signed $sums "$sums.sig") -ne $true) {
        Fail ("the release is not signed with Chatty's key: not installed. Someone may have tampered with it. " +
              "Please report it: https://github.com/$Repo/security/advisories/new")
    }
    if ((Get-Content $sums -TotalCount 1) -cmatch '^# Chatty (v[0-9]+\.[0-9]+\.[0-9]+)$') { return $Matches[1] }
    Fail "the release's signed list does not say which version it is for: not installed"
}

# The release's chatty.exe, into $new, checked against the release's signed SHA256SUMS.
# Returns which release it is, or $null if it cannot be downloaded.
function Download {
    $name = "chatty-$Target"
    $zip = Join-Path $work "$name.zip"
    $sums = Join-Path $work 'SHA256SUMS'
    $downloaded = $false
    if (UseGh) {
        $tag = @()
        if ($Version -ne 'latest') { $tag = @($Version) }
        gh release download @tag --repo $Repo --dir $work --pattern "$name.zip" --pattern SHA256SUMS --pattern SHA256SUMS.sig *> $null
        $downloaded = ($LASTEXITCODE -eq 0)
    }
    if (-not $downloaded) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseUrl/$name.zip" -OutFile $zip
            Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseUrl/SHA256SUMS" -OutFile $sums
        } catch {
            return $null
        }
        Remove-Item -Force "$sums.sig" -ErrorAction SilentlyContinue
        # Without it, CheckSums stops.
        try { Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseUrl/SHA256SUMS.sig" -OutFile "$sums.sig" } catch { }
    }
    $release = CheckSums $sums
    if (-not $release) { Fail 'the release could not be checked: not installed' }
    if ($Version -ne 'latest' -and $Version -ne $release) { Fail "asked for $Version, but got ${release}: not installed" }
    $expected = $null
    foreach ($line in Get-Content $sums) {
        $fields = $line -split '\s+'
        if ($fields.Count -ge 2 -and $fields[1].TrimStart('*') -eq "$name.zip") { $expected = $fields[0] }
    }
    $actual = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash
    if (-not $expected -or $expected -ne $actual) { # -ne ignores case, as hex digits may differ in it
        Fail "the download of $name.zip does not match its SHA-256 checksum: not installed. Try again later"
    }
    Expand-Archive -Force -Path $zip -DestinationPath $work
    Copy-Item -Force -Path (Join-Path $work "$name\chatty.exe") -Destination $new -ErrorAction Stop
    if ("v$(VersionOf $new)" -ne $release) { Fail "the program in release $release does not run on this computer, or is another version: not installed" }
    return $release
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
$installer = $null # the one that came with the program
$kept = Join-Path $data 'install.ps1'
# Locked ('chatty guard lock'): the locked program is the one that starts.
# (Not $env:ProgramFiles, which your other programs can change.)
$locked = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Chatty\chatty.exe'
try {
    if (-not $Source -and $here -and (Test-Path (Join-Path $here 'chatty.exe')) -and -not (Test-Path (Join-Path $here 'Cargo.toml'))) {
        Say "installing the ready-made Chatty from $here"
        Copy-Item -Force -Path (Join-Path $here 'chatty.exe') -Destination $new
        $installer = Join-Path $here 'install.ps1'
    } elseif ($Source) {
        Build
    } else {
        Say "downloading Chatty ($Version) ..."
        # Never build without being asked: that runs newer code than any release.
        $release = Download
        if (-not $release) {
            Fail ("could not download Chatty: nothing was installed. Check your internet connection (or $ReleaseUrl), " +
                  "then run this again.")
        }
        Say "downloaded $release, and it is genuine"
        $installer = Join-Path $work "chatty-$Target\install.ps1"
    }
    $runs = $false
    try { & $new --version *> $null; $runs = ($LASTEXITCODE -eq 0) } catch { }
    if (-not $runs) { Fail 'the program does not run on this computer' }
    $newVersion = VersionOf $new
    foreach ($program in $command, $locked) {
        if ($AllowOlder -or -not (Test-Path $program)) { continue }
        $installed = VersionOf $program
        if (-not $installed) { Say "the Chatty in $program does not say its version, so this may be an older one: $newVersion" }
        if ($installed -and $newVersion -lt $installed) {
            Fail "this is Chatty $newVersion, older than the $installed you have: not installed. If you do want the older one, add -AllowOlder (install.bat /older)"
        }
    }
    $moved = $false
    for ($try = 1; -not $moved -and $try -le 10; $try++) { # Windows can hold a program for a moment after it ends
        try { Move-Item -Force -Path $new -Destination $command -ErrorAction Stop; $moved = $true } catch { Start-Sleep -Milliseconds 300 }
    }
    if (-not $moved) { Fail "could not put chatty.exe into $bin. If Chatty is running, close it and try again." }
    # Keep the installer that came with it, if it can check the next release.
    if ($installer -and (Test-Path $installer) -and (Select-String -Quiet -Pattern "^\`$SigningKey = '[^']" -Path $installer)) {
        if ($installer -ne $kept) { Copy-Item -Force -Path $installer -Destination $kept }
        Say "to upgrade later, run: powershell -ExecutionPolicy Bypass -File `"$kept`""
    }
    $finished = $true
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
# PowerShell shows an unexpected error, leaves the block above and goes on here.
if (-not $finished) { Fail 'Chatty was not installed (see the error above)' }
# The locked program, if there is one, is the one that starts: upgrade it too.
if (Test-Path $locked) {
    & $command guard lock --yes
    if ($LASTEXITCODE -eq 0) {
        $command = $locked
        $bin = Split-Path $locked
    } else {
        Say "the locked Chatty is still the old version. To upgrade it, close Chatty and run: & '$command' guard lock"
    }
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

# The first time, in a terminal: start Chatty's setup right away.
$chattyHome = if ($env:CHATTY_HOME) { $env:CHATTY_HOME } else { Join-Path $env:USERPROFILE '.chatty' }
$console = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
if (-not $NoSetup -and $console -and -not (Test-Path (Join-Path $chattyHome 'identity.key'))) {
    Write-Host ''
    Say 'starting Chatty. From now on, start it with: chatty'
    Write-Host ''
    & $command
} else {
    Write-Host ''
    Write-Host 'Done. Type chatty to start (in a terminal window opened before now: close it and open a new one).' -ForegroundColor Green
}
if (-not $Piped) { exit 0 }
