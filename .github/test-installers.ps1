# Test which releases install.ps1 accepts: with releases, a signing key and an
# AppData folder made for the test, and without the network. (Made for Windows. With
# PowerShell 7 it runs on Linux too, except for what install.ps1 does to the PATH.)
# (Plain ASCII on purpose: Windows PowerShell 5.1 reads this file in the ANSI code page.)
#
# Usage: powershell -ExecutionPolicy Bypass -File .github/test-installers.ps1
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$t = Join-Path ([IO.Path]::GetTempPath()) "chatty-installers-$PID"
$name = 'chatty-x86_64-pc-windows-msvc'
$shell = (Get-Process -Id $PID).Path
New-Item -ItemType Directory -Path $t | Out-Null
$env:LOCALAPPDATA = Join-Path $t 'AppData'
$env:CHATTY_RELEASE_URL = 'https://test.invalid/release'
$env:CHATTY_VERSION = ''
$env:CHATTY_REPO = ''
$command = Join-Path $env:LOCALAPPDATA 'chatty\bin\chatty.exe'
$kept = Join-Path $env:LOCALAPPDATA 'chatty\install.ps1'
$sha256 = [Security.Cryptography.HashAlgorithmName]::SHA256
$pkcs1 = [Security.Cryptography.RSASignaturePadding]::Pkcs1

function NewKey { New-Object Security.Cryptography.RSACryptoServiceProvider 4096 }

function PublicHalf($key) { # as 'openssl pkey -pubout' writes it
    $before = '30820222300d06092a864886f70d01010105000382020f003082020a0282020100'
    [byte[]]$bytes = for ($i = 0; $i -lt $before.Length; $i += 2) { [Convert]::ToByte($before.Substring($i, 2), 16) }
    [Convert]::ToBase64String([byte[]]($bytes + $key.ExportParameters($false).Modulus + [byte[]](2, 3, 1, 0, 1)))
}

function Sign($folder, $key) {
    $sums = Join-Path $t "$folder/SHA256SUMS"
    [IO.File]::WriteAllBytes("$sums.sig", $key.SignData([IO.File]::ReadAllBytes($sums), $sha256, $pkcs1))
}

function WriteList($folder, $first) {
    $hash = (Get-FileHash -Algorithm SHA256 (Join-Path $t "$folder/$name.zip")).Hash.ToLower()
    [IO.File]::WriteAllText((Join-Path $t "$folder/SHA256SUMS"), "$first$hash  $name.zip`n")
}

function Release($folder, $version, $says = $version) {
    $files = Join-Path $t "$folder/$name"
    New-Item -ItemType Directory -Path $files | Out-Null
    $program = Join-Path $files 'chatty.exe'
    if ($env:OS -eq 'Windows_NT') {
        $code = 'public class P { public static int Main() { System.Console.WriteLine("chatty ' + $says + '"); return 0; } }'
        [IO.File]::WriteAllText("$t/program.cs", $code)
        & "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo "/out:$program" "$t\program.cs"
        if ($LASTEXITCODE -ne 0) { throw 'the test program was not built' }
    } else {
        [IO.File]::WriteAllText($program, "#!/bin/sh`necho 'chatty $says'`n")
        chmod +x $program
    }
    Copy-Item (Join-Path $t 'install.ps1') $files
    Compress-Archive -Path $files -DestinationPath (Join-Path $t "$folder/$name.zip")
    WriteList $folder "# Chatty v$version`n"
    Sign $folder $ours
}

function Has { if (Test-Path $command) { & $command --version } else { 'none' } }

$tests = 0
# The folder to download from; 'accepted' or what it must say; the version there afterwards.
function Check($what, $served, $want, $after, $installer, $options = '') {
    # In place of Invoke-WebRequest: takes the files from that folder.
    $run = "function Invoke-WebRequest([switch]`$UseBasicParsing, `$Uri, `$OutFile) { " +
        "Copy-Item -ErrorAction Stop (Join-Path '$t/$served' (`$Uri -split '/')[-1]) `$OutFile }; " +
        "& '$installer' -NoSetup -AllowAdmin $options *>&1 | Out-String -Width 1000; exit `$LASTEXITCODE"
    # Elsewhere than on Windows, Expand-Archive makes files that are no programs.
    if ($env:OS -ne 'Windows_NT') { $run = "function Expand-Archive([switch]`$Force, `$Path, `$DestinationPath) { unzip -qo `$Path -d `$DestinationPath; chmod -R +x `$DestinationPath }; $run" }
    $said = (& $shell -NoProfile -ExecutionPolicy Bypass -Command $run) -join "`n"
    $status = $LASTEXITCODE
    if ($env:OS -ne 'Windows_NT' -and $said -match 'could not add .* to your PATH') { $status = 0 } # no registry there
    if ($want -eq 'accepted') { $ok = $status -eq 0 } else { $ok = $status -ne 0 -and $said.Contains($want) }
    if (-not $ok -or (Has) -ne $after) {
        Write-Host $said
        throw "FAILED: $what (status $status, installed: $(Has))"
    }
    $script:tests++
    Write-Host "ok: $what"
}

$path = [Environment]::GetEnvironmentVariable('Path', 'User')
try {
    $ours = NewKey
    $other = NewKey
    $text = [IO.File]::ReadAllText((Join-Path $repo 'install.ps1'))
    [IO.File]::WriteAllText((Join-Path $t 'install.ps1'), ($text -replace '(?m)^\$SigningKey = ''[^'']*''', "`$SigningKey = '$(PublicHalf $ours)'"))
    [IO.File]::WriteAllText((Join-Path $t 'no-key.ps1'), ($text -replace '(?m)^\$SigningKey = ''[^'']*''', "`$SigningKey = ''"))
    $installer = Join-Path $t 'install.ps1'

    Release '0.9' '0.9.0'
    Release '0.10' '0.10.0'
    Release '0.11' '0.11.0'
    Release 'lies' '0.11.0' '0.12.0'
    foreach ($bad in 'archive', 'list', 'no-signature', 'other-key', 'claims-0.4.2', 'no-version') {
        Copy-Item -Recurse (Join-Path $t '0.11') (Join-Path $t $bad)
    }
    foreach ($bad in 'archive', 'list') { [IO.File]::AppendAllText((Join-Path $t "$bad/$name.zip"), 'more') }
    WriteList 'list' "# Chatty v0.11.0`n"
    Remove-Item (Join-Path $t 'no-signature/SHA256SUMS.sig')
    Sign 'other-key' $other
    WriteList 'claims-0.4.2' "# Chatty v0.4.2`n"
    WriteList 'no-version' ''
    Sign 'no-version' $ours

    $unsigned = "is not signed with Chatty's key"
    Check 'a signed release, without a key in the installer' '0.9' 'no key to check' 'none' (Join-Path $t 'no-key.ps1')
    Check 'a list signed with another key, on a new computer' 'other-key' $unsigned 'none' $installer
    Check 'a signed release' '0.9' 'accepted' 'chatty 0.9.0' $installer
    if ((Get-FileHash $kept).Hash -ne (Get-FileHash $installer).Hash) { throw 'FAILED: the installer was not kept' }
    Check 'an upgrade, with the installer kept from last time' '0.10' 'accepted' 'chatty 0.10.0' $kept
    Check 'an older release in place of the latest' '0.9' 'older than the 0.10.0 you have' 'chatty 0.10.0' $kept
    Check 'a changed archive' 'archive' 'does not match its SHA-256' 'chatty 0.10.0' $kept
    Check 'a changed archive and list' 'list' $unsigned 'chatty 0.10.0' $kept
    Check 'no signature' 'no-signature' 'signature could not be downloaded' 'chatty 0.10.0' $kept
    Check 'a list signed with another key' 'other-key' $unsigned 'chatty 0.10.0' $kept
    Check 'an unsigned list that says it is 0.4.2' 'claims-0.4.2' $unsigned 'chatty 0.10.0' $kept
    Check 'a signed list without a version' 'no-version' 'does not say which version' 'chatty 0.10.0' $kept
    Check 'a program of another version than the list' 'lies' 'is another version' 'chatty 0.10.0' $kept
    Check 'nothing to download' 'nowhere' 'could not download' 'chatty 0.10.0' $kept
    $env:CHATTY_VERSION = 'v0.11.0'
    Check 'another version than the one asked for' '0.9' 'asked for v0.11.0, but got v0.9.0' 'chatty 0.10.0' $kept
    $env:CHATTY_VERSION = 'v0.9.0'
    Check 'an older version, asked for by name only' '0.9' 'older than the 0.10.0 you have' 'chatty 0.10.0' $kept
    Check 'an older version, with -AllowOlder' '0.9' 'accepted' 'chatty 0.9.0' $kept '-AllowOlder'
    $env:CHATTY_VERSION = ''
    # The kept installer, with its key, is not replaced by one without.
    Copy-Item -Recurse (Join-Path $t "0.9/$name") (Join-Path $t 'no-key')
    Copy-Item -Force (Join-Path $t 'no-key.ps1') (Join-Path $t 'no-key/install.ps1')
    Check 'an unpacked archive without a key' 'nowhere' 'accepted' 'chatty 0.9.0' (Join-Path $t 'no-key/install.ps1')
    if ((Get-FileHash $kept).Hash -ne (Get-FileHash $installer).Hash) { throw 'FAILED: the kept installer lost its key' }
    Check 'an unpacked archive' 'nowhere' 'accepted' 'chatty 0.11.0' (Join-Path $t "0.11/$name/install.ps1")
    Check 'an unpacked older archive' 'nowhere' 'older than the 0.11.0 you have' 'chatty 0.11.0' (Join-Path $t "0.10/$name/install.ps1")
    Write-Host "all $tests tests of install.ps1 passed"
} finally {
    if ($env:OS -eq 'Windows_NT') { [Environment]::SetEnvironmentVariable('Path', $path, 'User') }
    Remove-Item -Recurse -Force $t -ErrorAction SilentlyContinue
}
