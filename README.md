# Chatty

End-to-end encrypted chat for you and your friends, in the terminal.

Messages are encrypted on your computer and decrypted on your friends'.
Your Chatty connects straight to theirs, through [Tor](https://www.torproject.org):
no company and no server in between sees what you write, or to whom.

```
  (o)  Home          bob  ● online
       connected                                              ((
▌ (o)  bob           bob 20:14                              ((  O
▌      online        pizza at 8?                           ( (O   ))
  (o)  carol                         you 20:15              ((  O  ))
       2 new                     see you there                ((  ))
  (8)  #friends
       1 online      [ write to bob                   ]
                     F1 menu   ↑ ↓ friends   PgUp read back   Ctrl-Q quit
```

Everyone has a ring of light, shaped by their key: yours is lime, your
friends' are violet, and in a chat the two are linked. The rings need a
terminal with 24-bit colour (Windows Terminal, and most on Linux); others
get the same window in plainer colours.

> **No outside review yet.** The cryptography comes from well-known,
> audited Rust libraries, but nobody outside the project has checked how
> Chatty puts them together. It's fine for chatting with friends. Don't
> use it where a bug could put someone in danger.

Chatty runs on **Linux and Windows**. macOS is deprecated: there are no
builds for it, it isn't tested, and Mac-only bugs won't be fixed.
`install.sh` will still build it from source on a Mac.

## Install

Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/Symantas/chatty/main/install.sh | sh
```

Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Symantas/chatty/main/install.ps1 | iex
```

The installer downloads the release for your computer, checks its SHA-256,
puts `chatty` on your PATH and starts it. Run it again to upgrade.

If you'd rather not pipe a script into your shell, download the archive
from the [latest release](https://github.com/Symantas/chatty/releases/latest),
unpack it and open `chatty.exe` (on Linux, run `./chatty`): it offers to
install itself, on the first page. Chatty isn't signed with a paid
certificate, so Windows may stop a downloaded copy; click "More info", then
"Run anyway".

While the repository is private, downloads need a GitHub login: install
[`gh`](https://cli.github.com), run `gh auth login` once, and the
installers will use it.

Upgrading from 0.2? Everyone has to upgrade at the same time, because 0.2
and 0.3 can't talk to each other. Your identity, contacts and relay carry
over.

## Getting started

Open Chatty. It asks for everything it needs once, on five pages:

1. **What Chatty may do.** Three switches: click one, or go to it
   with the arrows and press Enter:
   - *Install for me* puts Chatty in your Start menu (on Linux, with your
     other programs). It needs no administrator rights.
   - *Connect privately* reaches your friends directly, through Tor. If you
     have no Tor, Chatty gets the Tor Project's own build and checks it
     against a fingerprint built into Chatty.
   - *Watch for spy tools* lets Chatty look at the programs and devices of
     your computer for ones that could read it. If it finds one, it wipes your
     keys from memory and closes. It also tells you when a new keyboard is
     connected. What it sees never leaves your computer.
2. **Your name and passphrase.** The passphrase locks your keys, and nobody
   can recover it for you.
3. **Swap codes.** Copy your code (it starts with `chatty2.`) and send it to
   your friend, any way you like. It isn't secret. Paste theirs.
4. **Compare numbers**, on a call or in person. Your friend reads the number
   on their screen, and you say whether yours shows the same; then the other
   way round.
5. **Chat.** You can write to each other whenever both of you have Chatty
   open. The first time, it can take a few minutes until you see each other,
   because Tor has to connect.

Don't skip step 4. It's what protects you: if someone swapped a key on the
way, the numbers won't match, and you should answer no.

From then on, open Chatty and type your passphrase. To add another friend,
press F1 and pick "Copy my invite code", or "Add a friend" for theirs.

If you'd rather go through a relay that one of you runs (faster than Tor,
but it sees who writes to whom), turn *Connect privately* off, and see
[Running the relay](#running-the-relay). In a window smaller than 64 by 22,
or without a terminal, Chatty asks three plain questions instead, and sets
up a relay.

## Chatting

Your chats are on the left: Home (your invite code and notices), then each
contact and group, with unread counts. Press **Enter on an empty line** for
a menu with everything Chatty can do (F1 opens it too). Yes-or-no questions start on "No", so
pressing Enter by accident never agrees to anything.

| Key | |
|---|---|
| Enter | send; on an empty line, open the menu |
| Up / Down, with nothing typed | previous / next chat |
| Ctrl-N / Ctrl-P (or Alt-Down / Alt-Up) | next / previous chat, any time |
| Tab | complete a command, name or file |
| Page Up / Page Down | scroll back and forward |
| Up / Down, while typing | earlier input |
| F1 | the menu, with help in it |
| Ctrl-Q | quit |

The mouse works too: click a chat, a button or a choice in the menu, turn
the wheel to read back, and right-click to paste. To select text, hold
Shift while you drag.

If you'd rather type than use the menu:

| Command | |
|---|---|
| `/to bob`, `/to friends` | switch to a contact or group |
| `/msg bob hi` | send one message without switching |
| `/send photo.jpg`, `/send bob photo.jpg` | send a file |
| `/invite` | your invite code and safety number |
| `/add chatty1....` | add a friend from their invite code |
| `/accept bob` | let someone into your relay |
| `/verify bob` | show both safety numbers again |
| `/remove bob` | forget a contact |
| `/newgroup friends bob carol`, `/groupadd friends dave` | groups |
| `/contacts`, `/help`, `/quit` | |

Chatty keeps no history. Messages exist only on screen and are gone when
you quit. Whatever a friend sends is shown as plain text: it can't add
colours, move the cursor or mess with your terminal.

If you'd rather have nothing move on the screen, set `CHATTY_STILL=1`.

`chatty chat --simple` gives you a plain prompt instead of the full-screen
view, which works better with screen readers. In Git Bash, start Chatty
with `winpty chatty`, or your passphrase may show as you type it.

### Files

Send a file with `/send photo.jpg`, or type `/send ` and drop the file onto
the terminal. Files up to 1 GB go in the background while you keep
chatting, as fast as both connections allow (up to about 24 MB/s).

Files from friends are saved to `Downloads/chatty/<friend>/` in your home
folder (or `~/.chatty/received` if you have no Downloads folder). Chatty
never opens or runs them, and never overwrites anything: a second
`photo.jpg` becomes `photo (1).jpg`. Saved files are marked as downloaded
from the internet, so your system warns before opening them, and anything
that could run when opened gets a `_` added (`setup.exe_`). Treat them like
email attachments.

To change the size limit, start the chat with `chatty chat
--max-file-size 4000` (in MB). Both of you need the same setting.

## Other commands

| Command | |
|---|---|
| `chatty invite` | show your invite code and safety number |
| `chatty contacts`, `chatty remove-contact bob` | list or remove contacts |
| `chatty group create friends bob carol`, `chatty group add friends dave` | groups (each member creates the same group on their side) |
| `chatty add CODE` | add a friend from the terminal |
| `chatty host` | make this computer the relay (`--onion`: as a Tor onion service, with no IP address) |
| `chatty serve` | run the relay on its own, without chatting |
| `chatty relay` | show your relay; `chatty relay HOST --port N --fingerprint F` sets it |
| `chatty chat HOST` | chat on another relay once |
| `chatty reanchor` | trust `store.json` again after restoring a backup on purpose |
| `chatty tor` | reach your relay only through Tor (`tor on`, `tor off`), so it never sees your IP address |
| `chatty direct` | chat without a relay (`direct on`, `direct off`): you and your friends connect straight to each other, over Tor |
| `chatty guard` | see how Chatty's memory is protected; `guard watch on` or `off`: whether Chatty may look at other programs for spy tools; `guard devices on` or `off`: the same for connected devices; `guard lock` moves Chatty's program where only an administrator can change it; `guard install` turns on the kernel guard (Linux) |

## Hiding your IP address with Tor

The relay sees the IP address you connect from. To hide it, install
[Tor](https://www.torproject.org) (on Linux, the `tor` package; or keep Tor
Browser open) and run:

```sh
chatty tor on                         # the tor service, on 127.0.0.1:9050
chatty tor on --socks 127.0.0.1:9150  # Tor Browser
```

From then on Chatty reaches the relay only through Tor, and the relay sees
a Tor exit instead of you. It's never a direct connection: if Tor isn't
running, Chatty doesn't connect at all. The relay's name is handed to Tor,
not looked up on your network, and each connection gets its own Tor
circuit. The setting is kept in your signed `store.json`, so nobody can
turn it off by editing a file. `chatty tor` shows whether it's on and
whether Tor answers; `chatty tor off` turns it off.

Tor hides your address, not what the relay sees inside Chatty: it still
knows your username, who you write to and when. Relays with a `.onion`
address can only be reached with Tor on.

### A relay with no address: an onion service

If you host the relay, your invite code normally carries your home IP
address. To keep it out, run the relay as a Tor onion service:

```sh
chatty host --onion
```

Your relay then has a `.onion` address instead of an IP address, and
nothing is opened on your router. Chatty runs a Tor of its own for it (Tor
must be installed; it needs no administrator rights and leaves your
system's Tor alone), and keeps its keys in `~/.chatty/relay/onion/`, so
the address stays the same. Friends need Tor on (`chatty tor on`) to reach
it, and it takes a minute after you start Chatty before they can.
`chatty serve --onion` does the same for a relay that runs on its own.

## Chatting without a relay

A relay can't read your messages, but it sees who writes to whom, and when.
In relay-free mode there isn't one: you and your friends connect straight
to each other, over Tor. This is what *Connect privately* turns on in the
first run. If you came from a relay, each of you runs:

```sh
chatty direct on
```

If you have no Tor, Chatty offers to get it (from torproject.org, 24 to
34 MB, checked against a fingerprint built into Chatty; `CHATTY_TOR` picks
another `tor`). It then makes your own `.onion` address, your *inbox*, and prints a new invite
code that starts with `chatty2.`. Send it to every friend, also those who
have you already. They add it with `chatty add CODE`, and you add theirs.
Then everyone runs `chatty` as before. Nothing is opened on your router,
and nobody learns your IP address.

In the list of chats, `●` marks friends who are online and `○` those who
aren't. After you start Chatty it can take a few minutes before you see
who's online, because Tor has to connect first.

- You can only chat while both of you are online, as with a relay.
- Everyone in the group has to switch. Chatty never falls back to a relay
  for a friend who hasn't, because that relay would see what you wanted to
  hide.
- Anyone who has your invite code can tell whether you're online, though
  only your contacts get in.

`chatty direct` shows whether it's on, and `chatty direct off` goes back to
your relay. Your inbox's keys stay in `~/.chatty/inbox/`, so the address is
the same if you turn it on again.

## Running the relay

If the relay runs on your computer, `chatty` starts it when you open the
chat and stops it when you leave. Your friends can only reach it while
your chat is open.

For a relay that's always up, on a server say, use `chatty serve`. It runs
without the chat and forgets your private key once it has started. A
standalone relay can't ask you to let friends in, so each friend sends you
their invite code and you add it with `chatty add CODE`.

Chatty uses UPnP to find your public address and open port 7878 on your
router. The opening lasts an hour and is renewed while the relay runs. It double-checks the address
with api.ipify.org over HTTPS. If your router doesn't do UPnP, Chatty tells
you to forward TCP port 7878 to this computer yourself. On Windows, allow
`chatty.exe` through the firewall when asked, or friends can't connect.

The relay uses TLS 1.3 with its own certificate, kept in
`~/.chatty/relay/`. Friends' Chatty pins its fingerprint from your invite
code, the way SSH pins a host key. Useful `serve` options:

- `--name relay.example.org` to use a domain name instead of your IP
  (`--name 127.0.0.1` to try Chatty on one computer)
- `--port N` and `--host ADDRESS` to choose where it listens
- `--members members.json` to admit a fixed list of people instead of your
  contacts, so the relay machine doesn't need your identity
- `--tls-cert` and `--tls-key` to use a certificate from a CA such as
  Let's Encrypt
- `--dir` to keep the relay's files somewhere else

If the relay's certificate ever changes (say you lost `~/.chatty/relay/`),
friends' Chatty will refuse it until they run the `chatty relay ...` line
that `serve` prints, or add a new invite code.

## Install details

The installers never touch anything outside your home folder and don't
need administrator rights. They get Chatty from, in order:

1. the program next to them, if they came in a release archive;
2. the latest release, downloaded and checked against its `SHA256SUMS`
   (set `CHATTY_VERSION=v0.3.0` to pick a version);
3. a build from source, if there's no release for your computer, or always
   with `--source` (`install.bat /source`). On Linux, Rust is installed
   for you if it's missing. On Windows, install it yourself.

Source builds use `cargo build --release --locked`, so every dependency is
the exact version and checksum in `Cargo.lock`. You also need a C compiler
for the TLS library: `build-essential` or `gcc` on Linux, the Visual Studio
C++ build tools on Windows (`rustup-init.exe` offers them).

Pass options with `sh -s --` when piping:
`curl -fsSL .../install.sh | sh -s -- --source`. Other options are
`--no-modify-path` and `--no-setup` (`install.bat /quiet` on Windows).

| | Windows | Linux |
|---|---|---|
| program | `%LOCALAPPDATA%\chatty\bin\chatty.exe` | `~/.local/bin/chatty` |
| program, after `chatty guard lock` | `C:\Program Files\Chatty\chatty.exe` | `/opt/chatty/chatty` |
| source builds | `%LOCALAPPDATA%\chatty\build` | `~/.local/share/chatty/build` |
| uninstall | delete `%LOCALAPPDATA%\chatty` and remove it from your PATH | delete `~/.local/share/chatty`, `~/.local/bin/chatty` and the "Chatty" line in your shell's startup file |

If you locked Chatty, run `chatty guard lock --undo` before uninstalling.
Uninstalling leaves your identity and contacts in `~/.chatty`
(`%USERPROFILE%\.chatty` on Windows).

Chatty stores a fingerprint of your contact list in your OS keyring (the
Windows Credential Manager, or GNOME Keyring or KWallet on Linux), so an old
copy of the list can't be swapped back in. A Linux machine without a keyring
still works, without that protection, and Chatty reminds you each time. If
the keyring is there but locked, Chatty refuses to open your contacts
rather than skip the check. `CHATTY_NO_KEYRING=1` turns the keyring off.

### Your files

On Linux, `~/.chatty` and your received-files folder are readable only by
you, and Chatty checks this every time you unlock. Windows has no
equivalent, so there a file is only as private as the folder it's in. Your
user folder is private by default, so keep Chatty's files inside it.

Your contact list (`store.json`) is signed and encrypted, so someone who
can read your files can't see who your friends are, and can't change the
list without Chatty noticing.

## How it works

The short version. [docs/how-it-works.md](docs/how-it-works.md) has every
detail.

- **Identity.** You have an Ed25519 key pair. The private key is encrypted
  with ChaCha20-Poly1305 under a key derived from your passphrase with
  scrypt, so every guess at your passphrase costs an attacker about
  128 MiB of memory.
- **Sessions.** Each conversation starts with a signed X25519 handshake,
  checked against the key you verified with safety numbers. Session keys
  are thrown away afterwards (forward secrecy), and sessions re-key every
  100 messages or 10 minutes, so stolen session keys stop working soon
  after.
- **Messages.** Every message gets its own key from a hash ratchet, is
  padded to a fixed size so its length doesn't give it away, and carries a
  counter, so tampered, replayed or dropped messages are caught. Friends
  acknowledge what they receive, so you find out if the relay holds
  messages back.
- **Groups** are just a separately encrypted copy for each member. There's
  no shared group key to leak.
- **The relay** only admits you and your verified contacts. You log in by
  signing a challenge tied to that relay's name, so a malicious relay can't
  replay your login somewhere else.
- **Files** travel as ordinary encrypted messages, in 252 KiB parts, and
  are checked against a SHA-256 of the whole file before they get their
  name.

Nothing is hand-rolled: the crypto comes from the
[RustCrypto](https://github.com/RustCrypto) and
[dalek](https://github.com/dalek-cryptography) crates, and TLS from
[rustls](https://github.com/rustls/rustls) with
[aws-lc-rs](https://github.com/aws/aws-lc-rs), using post-quantum hybrid key
exchange where both ends support it. Chatty is written in Rust, with
`unsafe` code only in a few small, commented places, and wipes keys from
memory once it's done with them.

## Threat model

The full list, with the reasoning behind each item, is in
[docs/how-it-works.md](docs/how-it-works.md#threat-model).

**Chatty protects you from:**

- anyone reading your messages in transit, including whoever runs the relay;
- forged, changed, replayed or redirected messages;
- someone swapping a friend's key, as long as you compared safety numbers;
- strangers using your relay, or someone taking over its address;
- malformed data, malicious file names and floods from strangers;
- a relay that silently drops messages (you get a warning);
- someone with access to your files but not your passphrase, including a
  stolen laptop, as long as your passphrase is strong.

**It doesn't protect you from:**

- **The relay knowing who talks to whom, and when**, unless you
  [chat without one](#chatting-without-a-relay). Padding hides how long
  each message is, not that you're talking.
- **Your IP address**, unless you use [Tor](#hiding-your-ip-address-with-tor).
  The relay sees the address you connect from; and if you host the relay
  (except [as an onion service](#a-relay-with-no-address-an-onion-service)),
  everyone with your invite code learns yours.
- **Malware on your computer.** It can log your passphrase as you type it,
  read your screen, or replace Chatty. No app can fully stop that.
- **What your friends send you.** Chatty proves a file came from your
  friend unchanged, not that it's safe.
- **Skipping verification.** If you don't compare safety numbers, you're
  trusting whoever handed you the key.
- **A tampered relay address in an invite code.** Safety numbers cover the
  key, not the relay. A fake relay could see who you talk to and drop
  messages, but not read or forge them.
- **A relay that drops everything.** You'll eventually see "not confirmed
  delivered", but you can't tell that apart from a friend going offline.

### Keys in memory

While Chatty runs, your keys are in memory, so it works hard to keep
other programs out. `chatty guard` shows what's on.

1. **Locked down.** Chatty turns off core dumps, and on Linux makes itself
   impossible for your other programs to debug or read. On Windows it
   narrows who may open its process, and blocks run-time code generation
   and hook DLLs; other programs can't take over its threads, and only DLLs
   signed by Microsoft load after it starts. On Linux it won't unlock while a debugger is attached.
   Your identity key, the keys of your chats and the key to your contact
   list each sit on their own memory page, locked in RAM, and readable only
   for the moment Chatty uses them. In between, they are encrypted on Windows,
   and out of the kernel's own view on Linux (5.14 or later, where enabled;
   the computer then doesn't hibernate while Chatty is open). Freed memory is
   wiped.
2. **Watching for tampering.** Every two seconds, Chatty checks itself for
   debuggers, injected code, and changes to its own code or your key. If
   you allow it (the first run asks, `chatty guard watch on` or `off`
   changes it), it also looks at the other programs on your computer, for
   memory tools (Cheat Engine, x64dbg, IDA, Frida, GDB and others) and
   processes holding its memory open. If it finds any, it wipes your keys
   and exits with status 70. That includes a memory tool you started for
   something else. Add names with `CHATTY_EXTRA_KNOWN_TOOLS=tool1,tool2`.
   To debug Chatty on purpose, set `CHATTY_ALLOW_DEBUGGING=1`.
3. **Watching for spying devices** (if you allow it: the first
   run asks, `chatty guard devices on` or `off` changes it).
   A card in a PCI Express or Thunderbolt slot can read all your computer's
   memory without any program, and a gadget can pose as a keyboard. While
   Chatty is open, it tells you about a new keyboard or device, and wipes its
   keys and closes for a known memory-reading board, or for any new device
   your computer can't confine. `chatty guard` shows whether your computer's
   own protections (Kernel DMA Protection, Secure Boot, Memory integrity) are
   on, and how to turn them on. Those matter more than this check: a
   disguised card put in while the computer was off looks like any other.
4. **The kernel guard** (Linux, optional). Layers 1 and 2 run as
   you, so root could still get in. `chatty guard install` loads a small
   eBPF program into the kernel that stops every other process, root
   included, from reading Chatty's memory. It asks before loading, uses
   `sudo` for the password, and is gone after a reboot unless you pass
   `--boot`. While a Chatty is open, nobody can switch it off for that Chatty.
   Your kernel needs BPF LSM enabled (`bpf` in
   `/sys/kernel/security/lsm`). Windows would need a driver signed by
   Microsoft, which Chatty doesn't have.

4. **A locked program** (optional). Chatty installs into a folder of
   yours, where malware running as you could swap it for a fake that asks
   for your passphrase. `chatty guard lock` moves it to a folder that only
   an administrator can change. It asks before moving, then your system asks
   for administrator rights: now, and at each upgrade. Malware can still
   change your shortcuts or PATH to start something else. On Windows,
   whether locked or not, the libraries Chatty is linked with load only from
   Windows' own folder, not from files placed next to `chatty.exe`.

None of this is bulletproof. A renamed tool gets past the name list, root
can load kernel code of its own, and on Windows an administrator can read Chatty's
memory. Antivirus or overlay software that injects into every program, or
Task Manager run as administrator, can trigger a false alarm.

## Development

```sh
cargo test                       # all tests, in seconds
cargo clippy --all-targets       # lints
cargo fmt                        # formatting
cargo build --release --locked   # target/release/chatty
sudo cargo test guard            # the kernel guard, for real (root and BPF LSM)
bpf/build.sh                     # rebuild the guard after editing bpf/chatty_guard.bpf.c
sudo bpf/check.sh                # test the guard's logic where LSM programs are refused
```

CI (`.github/workflows/tests.yml`) runs the tests on Linux and Windows, on
the latest stable Rust and on 1.89, the oldest supported. It also checks
lints and formatting, audits dependencies, and runs both installers.

To release, bump `version` in `Cargo.toml` and merge to `main`.
`release.yml` tags it, builds and tests Linux (x86-64, ARM64) and Windows
binaries, and publishes them with their `SHA256SUMS`.

To measure file speed through a real relay:

```sh
CHATTY_BENCH_MB=25 CHATTY_BENCH_RTT_MS=50 cargo test --release --test throughput -- --ignored --nocapture
```

| File | What's in it |
|---|---|
| `src/crypto.rs` | identities, handshake, ratcheting sessions, the key file |
| `src/protocol.rs`, `src/json.rs` | message types and strict JSON |
| `src/keystore.rs` | contacts, groups and relay on disk, signed; rollback protection |
| `src/server.rs` | the relay |
| `src/client.rs` | login, sessions, re-keying, delivery tracking |
| `src/tor.rs`, `src/tor_bundle.rs`, `src/mesh.rs` | Tor and onion services, getting Tor, chatting without a relay |
| `src/chats.rs`, `src/files.rs` | conversations, file transfer, safe file names |
| `src/invite.rs`, `src/tls.rs`, `src/hosting.rs` | invite codes, certificates, UPnP |
| `src/cli.rs`, `src/app.rs`, `src/screen.rs` | commands, the chat window, the simple screens |
| `src/welcome.rs`, `src/install.rs` | the first run and unlocking, Chatty installing itself |
| `src/look.rs`, `src/rings.rs` | colours and drawing, the rings of light |
| `src/window.rs`, `src/motion.rs` | the full-screen window and the mouse, and how things glide |
| `src/hardening.rs`, `src/alloc.rs`, `src/locked.rs` | process hardening, wiping allocator, guarded key memory |
| `src/integrity.rs`, `src/hardware.rs`, `src/guard.rs`, `bpf/` | tamper watchdog, spying devices, kernel guard |

`tests/` holds the integration tests: the quick start run for real
(`cli.rs`), clients against real and malicious relays (`client.rs`), and
the relay's limits (`server.rs`).

## Security

Found a vulnerability? Please report it privately, as described in
[SECURITY.md](SECURITY.md), not in a public issue.

## License

[Apache License 2.0](LICENSE)
