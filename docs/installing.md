# Installing Chatty

The short way is in the [README](../README.md#install). This page has the
options, where Chatty keeps things, and how to remove it.

## What the installers do

The installers never touch anything outside your home folder and don't need
administrator rights, except to upgrade a [locked Chatty](#locking-the-program). They get Chatty from:

1. the program next to them, if they came in a release archive;
2. the latest release, downloaded and [checked](#checking-a-download)
   (set `CHATTY_VERSION=v0.4.2` to pick a version, 0.4.2 or later);
3. a build from source, only if you ask for it with `--source`
   (`install.bat /source`). It has changes that are in no release yet. On
   Linux, Rust is installed for you if it's missing. On Windows, install it
   yourself.

If there's nothing to download, they say so and install nothing.

Pass options with `sh -s --` when piping:
`curl -fsSL .../install.sh | sh -s -- --source`. Other options are
`--no-modify-path` and `--no-setup` (`install.bat /quiet` on Windows).

They never replace Chatty with an older version, unless you add
`--allow-older` (`install.bat /older`). A build from source isn't signed.
Run them as yourself, not with `sudo` or in an administrator's window.

## Without an installer

Download the archive for your computer from the
[latest release](https://github.com/Symantas/chatty/releases/latest), unpack
it and open `chatty.exe` (on Linux, run `./chatty`). It offers to install
itself, on the first page.

Chatty isn't signed with a paid certificate, so Windows may stop a
downloaded copy: click "More info", then "Run anyway".

## Checking a download

Every release after 0.4.2 is signed with a key that is not on GitHub, so
someone who takes over the GitHub account can't make a release that your
installer accepts. The installers check that signature, that the release isn't
older than your Chatty, and the SHA-256 of what they download. They stop if
anything is wrong. (They know 0.4.2 itself by its checksums.) On Linux this
needs `openssl`.

The very first time, you still trust GitHub for the installer itself. After
installing a signed release, it leaves a copy on your computer that has the
key: [upgrade](#upgrading) with that copy.

To check an archive yourself, download it with `SHA256SUMS` and
`SHA256SUMS.sig` from the same release. With the installer you already have:

```sh
{ echo "-----BEGIN PUBLIC KEY-----"
  sed -n 's/^SIGNING_KEY=//p' ~/.local/share/chatty/install.sh | fold -w 64
  echo "-----END PUBLIC KEY-----"; } > chatty-key.pem
openssl dgst -sha256 -verify chatty-key.pem -signature SHA256SUMS.sig SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

The first line of `SHA256SUMS` says which version it is for.
From version 0.4.0 on, you can also check that a file comes from this
repository's own release workflow, with
[GitHub's command line program](https://cli.github.com):

```sh
gh attestation verify chatty-x86_64-unknown-linux-musl.tar.gz -R Symantas/chatty
```

## Building from source

Source builds use `cargo build --release --locked`, so every dependency is
the exact version and checksum in `Cargo.lock`. You also need a C compiler
for the TLS library: `build-essential` or `gcc` on Linux, the Visual Studio
C++ build tools on Windows (`rustup-init.exe` offers them).

macOS is deprecated: there are no builds for it, it isn't tested, and
Mac-only bugs won't be fixed. `install.sh --source` will still build it from
source on a Mac.

## Upgrading

Run the installer that the last one left on your computer. It has the key to
check the new release with, so nobody can swap it on the way.

```sh
sh ~/.local/share/chatty/install.sh
```

On Windows, in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\chatty\install.ps1"
```

If it isn't there (after 0.4.2 or older), run the one from the
[README](../README.md#install) once more. Your identity, contacts and relay
stay.

Chatty 0.3 and 0.4 understand each other when you chat through a relay. To
chat without one, both of you need 0.4: older versions can't read the invite
codes for it, which start with `chatty2.`

Chatty 0.2 can't talk to later versions, so when you come from 0.2, everyone
has to upgrade at the same time.

## Locking the program

Chatty installs into a folder of yours, where malware running as you could swap
it for a fake that asks for your passphrase. To stop that:

```sh
chatty guard lock          # move it where only an administrator can change it
chatty guard lock --undo   # move it back
```

It asks before it moves. Then your system asks for administrator rights: now,
and each time you upgrade. On Windows, the question names "Windows Command
Processor", because Windows' own tools copy the program, not Chatty itself. Your menu
entry and the `chatty` command then start the locked program.

Malware can still change your shortcuts or PATH to start something else, and one
with administrator rights can change anything.

## Where things are

| | Windows | Linux |
|---|---|---|
| program | `%LOCALAPPDATA%\chatty\bin\chatty.exe` | `~/.local/bin/chatty` |
| program, once locked | `C:\Program Files\Chatty\chatty.exe` | `/usr/local/bin/chatty` |
| menu entry | `Chatty` in your Start menu | `~/.local/share/applications/chatty.desktop` |
| Tor, if Chatty got it | `%LOCALAPPDATA%\chatty\tor` | `~/.local/share/chatty/tor` |
| source builds | `%LOCALAPPDATA%\chatty\build` | `~/.local/share/chatty/build` |
| identity, contacts, relay | `%USERPROFILE%\.chatty` | `~/.chatty` |
| files from friends | `Downloads\chatty` | `~/Downloads/chatty` |

## Uninstalling

- **If you locked Chatty,** run `chatty guard lock --undo` first (on Linux, after
  `chatty guard remove` if you turned on the kernel guard, which locks it too).
- **Windows:** delete `%LOCALAPPDATA%\chatty`, remove it from your PATH, and
  delete Chatty from your Start menu.
- **Linux:** delete `~/.local/share/chatty`, `~/.local/bin/chatty`,
  `~/.local/share/applications/chatty.desktop` and the "Chatty" line in your
  shell's startup file.

This leaves your identity and contacts in `~/.chatty`
(`%USERPROFILE%\.chatty` on Windows). Delete that folder too if you are done
with them: nobody can bring them back.

## Your files

On Linux, `~/.chatty` and your received-files folder are readable only by
you, and Chatty checks this every time you unlock. Windows has no
equivalent, so there a file is only as private as the folder it's in. Your
user folder is private by default, so keep Chatty's files inside it.

Your contact list (`store.json`) is signed and encrypted, so someone who
can read your files can't see who your friends are, and can't change the
list without Chatty noticing.

## The keyring

Chatty stores a fingerprint of your contact list in your OS keyring (the
Windows Credential Manager, or GNOME Keyring or KWallet on Linux), so an old
copy of the list can't be swapped back in. A Linux machine without a keyring
still works, without that protection, and Chatty reminds you each time. If
the keyring is there but locked, Chatty refuses to open your contacts
rather than skip the check. `CHATTY_NO_KEYRING=1` turns the keyring off.
