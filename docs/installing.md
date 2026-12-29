# Installing Chatty

The short way is in the [README](../README.md#install). This page has the
options, where Chatty keeps things, and how to remove it.

## What the installers do

The installers never touch anything outside your home folder and don't need
administrator rights, except to upgrade a [locked Chatty](#locking-the-program). They get Chatty from:

1. the program next to them, if they came in a release archive;
2. the latest release, downloaded and checked against its `SHA256SUMS`
   (set `CHATTY_VERSION=v0.3.0` to pick a version);
3. a build from source, only if you ask for it with `--source`
   (`install.bat /source`). It has changes that are in no release yet. On
   Linux, Rust is installed for you if it's missing. On Windows, install it
   yourself.

If there's nothing to download, they say so and install nothing.

On Windows, the installer also puts Chatty in your Start menu, and opens it the first
time.

Pass options with `sh -s --` when piping:
`curl -fsSL .../install.sh | sh -s -- --source`. Other options are
`--no-modify-path` and `--no-setup` (`install.bat /quiet` on Windows).

They never replace Chatty with an older version, unless you add
`--allow-older` (`install.bat /older`). Run them as yourself, not with `sudo`
or in an administrator's window.

## Opening it on Windows

From the Start menu, Chatty opens without a console window. Before Windows 11 24H2,
Windows opens one all the same: Chatty closes it at once, and you see a button in the
taskbar for a moment. If Chatty can't start, a message box says why.

`chatty` in a terminal does the same, and the terminal waits until you close Chatty.
`chatty --terminal` chats in the terminal itself.

## Without an installer

Download the archive for your computer from the
[latest release](https://github.com/Symantas/chatty/releases/latest), unpack
it and open `chatty.exe`, which also installs itself as you set it up. On Linux, run
`./chatty`, which offers to on its first page.

Chatty isn't signed with a paid certificate, so Windows may stop a
downloaded copy: click "More info", then "Run anyway".

## Checking a download

The installers compare what they download with the release's `SHA256SUMS`.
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

Run the installer again. Your identity, contacts and address stay.

**From 0.7 to 0.8:** everyone has to upgrade. Your codes, contacts and safety numbers stay.

**From 0.6 to 0.7:** everyone has to upgrade and
[swap new invite codes once](connecting.md#coming-from-06-or-older). Your contacts and
safety numbers stay.

**From 0.4 to 0.5:** Chatty has no relays any more. If you chatted through one,
everyone has to upgrade and
[swap new invite codes once](connecting.md#if-you-used-a-relay-before). If you
already chatted without a relay, nothing changes, and 0.5 can chat with 0.4.

## Turning protection on

Closed memory, separate processes and their limits need no permission, and are always on.
**Chatty Guard** adds the rest:

- it [looks for spy tools and devices](memory-protection.md#3-watching-for-spy-tools-and-devices)
  while it is open;
- its program is [locked](#locking-the-program);
- on Linux, its [kernel guard](memory-protection.md#4-the-kernel-guard-linux) loads at every start.

**In the window on Windows** it is off until you click Enable, on the first page or in
Settings. A page says what changes. Then Windows asks for your permission, and Chatty
restarts. If you refuse, Settings says "partly on", what is missing, and offers to try
again. Turning it off takes your passphrase. The installer neither turns it on nor asks.

**In a terminal,** a page offers it the first time you open Chatty: press Enter to agree.

In a terminal, each time you open your chats, a line says "Protection: full", or what is missing
and why. `chatty guard` shows the list, `chatty guard on` turns on what is
off, and `chatty guard off` turns protection off, with your passphrase.

## Locking the program

Chatty installs into a folder of yours, where malware running as you could swap
it for a fake that asks for your passphrase. Locked, it is in a folder that only
an administrator can change. Chatty Guard does that. To do only this:

```sh
chatty guard lock          # move it where only an administrator can change it
chatty guard lock --undo   # move it back
```

It asks before it moves. Then your system asks for administrator rights: now,
and each time you upgrade. On Windows, the question names "Windows Command
Processor", because Windows' own tools copy the program, not Chatty itself. Your menu
entry and the `chatty` command then start the locked program.

A locked Chatty upgrades itself: the installer downloads the new version. The Chatty
you have asks GitHub itself which SHA-256 that version must have, and only then puts
it in its own place. The new one is never run from your folders, nor from anywhere
before that. One you built, or got elsewhere, needs `--allow-elsewhere`
(`install.bat /elsewhere`): then nobody has checked it but you. (A Chatty locked by
0.7 or older can't upgrade itself yet: the installer says which command to run once.)

On Linux, nobody but an administrator can read the locked program either (mode
711). Linux then [closes Chatty to your other programs](memory-protection.md#1-closed-to-other-programs)
from its first instruction. Chatty can't read its own file then, so root writes
its hashes next to it, in `chatty.sums`. If someone changes either, Chatty says so,
and `chatty guard lock` corrects it.

Malware can still change your shortcuts or PATH to start something else, and one
with administrator rights can change anything.

## Where things are

| | Windows | Linux |
|---|---|---|
| program | `%LOCALAPPDATA%\chatty\bin\chatty.exe` | `~/.local/bin/chatty` |
| program, once locked | `C:\Program Files\Chatty\chatty.exe` | `/usr/local/bin/chatty` |
| its hashes, once locked | | `/usr/local/bin/chatty.sums` |
| menu entry | `Chatty` in your Start menu | `~/.local/share/applications/chatty.desktop` |
| Tor, if Chatty got it | `%LOCALAPPDATA%\chatty\tor` | `~/.local/share/chatty/tor` |
| source builds | `%LOCALAPPDATA%\chatty\build` | `~/.local/share/chatty/build` |
| identity, contacts, your address | `%USERPROFILE%\.chatty` | `~/.chatty` |
| files from friends | `Downloads\chatty` | `~/Downloads/chatty` |
| [other profiles](using-chatty.md#separate-profiles), with their files | `%USERPROFILE%\.chatty-profiles` | `~/.chatty-profiles` |
| empty folders that Windows keeps for Chatty's own processes; any erase removes them | `%LOCALAPPDATA%\Packages\chatty.network`, `chatty.files`, `chatty.window` | |

## Uninstalling

`chatty wipe --program` erases your identity, contacts and settings, and removes
the program, after asking. Received files go only if you say yes. What erasing
can't promise is in [Erasing Chatty](using-chatty.md#erasing-chatty). Three things
need your help:

- **A program you locked** (`chatty guard lock`) can only be removed by an
  administrator. Then the program stays, and Chatty says so. Undo the lock first,
  as below.
- **On Windows** a running program can't delete itself. Chatty names the file
  that is left: delete it once Chatty is closed.
- **The entry in your PATH** (Windows), or the "Chatty" line in your shell's
  startup file (Linux), stays. It does no harm.

To remove the program by hand and keep your identity:

- **If you locked Chatty,** run `chatty guard lock --undo` first (on Linux, after
  `chatty guard remove` if you turned on the kernel guard, which locks it too).
- **Windows:** delete `%LOCALAPPDATA%\chatty`, remove it from your PATH, and
  delete Chatty from your Start menu.
- **Linux:** delete `~/.local/share/chatty`, `~/.local/bin/chatty`,
  `~/.local/share/applications/chatty.desktop` and the "Chatty" line in your
  shell's startup file.

This leaves your identity and contacts in `~/.chatty`
(`%USERPROFILE%\.chatty` on Windows), and other profiles in `.chatty-profiles`
beside it. Delete both folders too if you are done with them, or better, run `chatty wipe --all` before you remove
the program: that also clears your keyring. Nobody can bring them back.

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

`chatty wipe` takes Chatty's entries out of the keyring again. If the keyring is
locked then, your key file goes all the same, and the next start of Chatty tries
the keyring once more. An entry may stay, and Chatty says so, if your contact list
was last changed by 0.6.0 or older. Entries for a place your Chatty folder was moved
from stay too. They hold a counter and a checksum, no secret, but may name your
public key.

## Your key and your computer

Where there is a keyring, setup ties your key to your computer: opening it then
takes your passphrase and a secret that only the keyring has, so a copy of your
Chatty folder can't be opened elsewhere. If you set up with 0.5.0 or older, Chatty
asks you once in a terminal. "Recovery code" in the window's Settings, or `chatty recovery-code`,
does it at any time.

You get a **recovery code**, and type it back once. Write it on paper. Without
the keyring's secret, only that code together with your passphrase opens your
key, so keep the code *and* a copy of your Chatty folder somewhere else.

- **A new computer, or a lost keyring:** put the folder in place, then choose
  "I have a recovery code" on the first page of the window, or run `chatty recover`. Where there is no keyring, your passphrase alone protects
  the key from then on.
- **Someone may have seen the code:** `chatty recovery-code` makes a new one, and
  the old one stops working for the key file you have now.
- **Older copies** of `identity.key`, in a backup for example, still open the way
  they did when they were made. Replace them after tying your key or changing
  your passphrase (`chatty passphrase`).
- **The old key file** is overwritten once the new one is safely on the disk, so that your old
  passphrase opens nothing any more. A power cut in between leaves one that opens. But
  overwriting doesn't reach everything: an SSD may keep the old data in its spare parts, file systems that
  never write in place (btrfs, ZFS, APFS, ReFS) keep it until they need the room, and
  snapshots and backups keep it for good. If someone may know your old passphrase and
  has such a copy, make a new identity. Encrypting your disk helps against a stolen one.
- **Over SSH** the keyring is often out of reach. Then a tied key doesn't open.
- **Going back:** Chatty 0.5.0 and older can't open a tied key, and call it
  corrupted.

Malware that runs as you can usually read your keyring too, so this protects
against stolen copies, not against that.
