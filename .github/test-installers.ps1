# Test which releases install.ps1 accepts: with releases and an AppData
# folder made for the test, and without the network. (Made for Windows. With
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
$installer = Join-Path $repo 'install.ps1'
$command = Join-Path $env:LOCALAPPDATA 'chatty\bin\chatty.exe'
function Release($folder, $version) {
    $files = Join-Path $t "$folder/$name"
    New-Item -ItemType Directory -Path $files | Out-Null
    $program = Join-Path $files 'chatty.exe'
    if ($env:OS -eq 'Windows_NT') {
        # The attribute is what an installer reads without running the program.
        $code = '[assembly: System.Reflection.AssemblyConfiguration("chatty-version=' + $version + ';")] public class P { public static int Main() { System.Console.WriteLine("chatty ' + $version + '"); return 0; } }'
        [IO.File]::WriteAllText("$t/program.cs", $code)
        & "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo "/out:$program" "$t\program.cs"
        if ($LASTEXITCODE -ne 0) { throw 'the test program was not built' }
    } else {
        [IO.File]::WriteAllText($program, "#!/bin/sh`necho 'chatty $version'`n# chatty-version=$version;`n")
        chmod +x $program
    }
    Copy-Item $installer $files
    Compress-Archive -Path $files -DestinationPath (Join-Path $t "$folder/$name.zip")
    $hash = (Get-FileHash -Algorithm SHA256 (Join-Path $t "$folder/$name.zip")).Hash.ToLower()
    $programHash = (Get-FileHash -Algorithm SHA256 $program).Hash.ToLower()
    [IO.File]::WriteAllText((Join-Path $t "$folder/SHA256SUMS"), "$hash  $name.zip`n$programHash  $name/chatty.exe`n")
}

function Has { if (Test-Path $command) { & $command --version } else { 'none' } }

$tests = 0
# The folder to download from; 'accepted' or what it must say; the version there afterwards.
function Check($what, $served, $want, $after, $installer, $options = '') {
    # In place of Invoke-WebRequest: takes the files from that folder.
    $run = "function Invoke-WebRequest([switch]`$UseBasicParsing, `$Uri, `$OutFile) { " +
        "`$file = Join-Path '$t/$served' (`$Uri -split '/')[-1]; " +
        "if (`$OutFile) { Copy-Item -ErrorAction Stop `$file `$OutFile } else { @{ Content = [IO.File]::ReadAllBytes(`$file) } } }; " +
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
    Release '0.9' '0.9.0'
    Release '0.10' '0.10.0'
    Release '0.11' '0.11.0'
    foreach ($bad in 'damaged', 'not-listed', 'other-program') { Copy-Item -Recurse (Join-Path $t '0.11') (Join-Path $t $bad) }
    [IO.File]::AppendAllText((Join-Path $t "damaged/$name.zip"), 'more')
    $sums = Join-Path $t 'not-listed/SHA256SUMS'
    [IO.File]::WriteAllText($sums, [IO.File]::ReadAllText($sums).Replace('chatty', 'other'))
    $sums = Join-Path $t 'other-program/SHA256SUMS'
    [IO.File]::WriteAllText($sums, ([IO.File]::ReadAllText($sums) -replace "[0-9a-f]{64}(?=  $name/)", ('0' * 64)))

    Check 'a damaged archive, on a new computer' 'damaged' 'does not match its SHA-256' 'none' $installer
    Check 'a release' '0.9' 'accepted' 'chatty 0.9.0' $installer
    Check 'an upgrade' '0.10' 'accepted' 'chatty 0.10.0' $installer
    Check 'an older release in place of the latest' '0.9' 'older than the 0.10.0 you have' 'chatty 0.10.0' $installer
    Check 'a damaged archive' 'damaged' 'does not match its SHA-256' 'chatty 0.10.0' $installer
    Check 'an archive that is not in the list' 'not-listed' 'does not match its SHA-256' 'chatty 0.10.0' $installer
    Check 'a program that is not the one in the list' 'other-program' 'does not match its SHA-256' 'chatty 0.10.0' $installer
    Check 'nothing to download' 'nowhere' 'could not download' 'chatty 0.10.0' $installer
    Check 'an older version, with -AllowOlder' '0.9' 'accepted' 'chatty 0.9.0' $installer '-AllowOlder'
    Check 'an unpacked archive' 'nowhere' 'accepted' 'chatty 0.11.0' (Join-Path $t "0.11/$name/install.ps1")
    Check 'an unpacked older archive' 'nowhere' 'older than the 0.11.0 you have' 'chatty 0.11.0' (Join-Path $t "0.10/$name/install.ps1")
    Write-Host "all $tests tests of install.ps1 passed"
} finally {
    if ($env:OS -eq 'Windows_NT') { [Environment]::SetEnvironmentVariable('Path', $path, 'User') }
    Remove-Item -Recurse -Force $t -ErrorAction SilentlyContinue
}
