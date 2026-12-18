# Chatty

End-to-end encrypted command-line chat for you and your friends, written
in Rust: memory-safe, with secret keys wiped from memory once used.

Messages are encrypted on your computer and can only be decrypted on your
friends' computers. The relay server that passes them along sees only
scrambled bytes. It cannot read, change or forge a message without being
detected.

```
 Chatty · alice · relay 84.15.1.2:7878 (on this computer) · connected
 Chats        │[20:14] bob: pizza at 8?
   Home       │[20:15] you: see you there
 ▸ bob        │
   carol  2   │
   #friends   │
──────────────┴──────────────────────────────────────────────────────
to bob> _
 Enter send · Tab complete · Ctrl-N/Ctrl-P next/previous chat · F1 help · Ctrl-Q quit
```

> **Not independently reviewed.** Chatty's cryptography comes from widely
> used, audited libraries, but the way Chatty combines them (handshake,
> ratchet, relay protocol) has not been reviewed by outside experts. Fine
> for chatting with friends; don't rely on it where a mistake could put
> someone at risk. See the [threat model](#threat-model).

## Quick start

You need one friend whose computer the others can reach to run the relay
(Chatty sets that up for them). Chatty works the same on Windows and
Linux, and installs in seconds: nothing else to install first.

**macOS is deprecated.** There is no ready-made Chatty for it, it is not
tested, and nothing is fixed for it any more. `install.sh` still builds it
from source on a Mac, as it stands, and says so.

**1. Install** (everyone): one command, which downloads Chatty for your
computer, checks it, puts it on your PATH and starts its setup (step 2):

Linux, in a terminal:

```sh
curl -fsSL https://raw.githubusercontent.com/Symantas/chatty/main/install.sh | sh
```

Windows, in PowerShell (Start menu, type "PowerShell"):

```powershell
irm https://raw.githubusercontent.com/Symantas/chatty/main/install.ps1 | iex
```

Run the same command again to upgrade. Rather not pipe a script from the
internet? Download the archive for your computer from the [latest
release](https://github.com/Symantas/chatty/releases/latest), unpack it, and
run `install.sh` in it (Windows: double-click `install.bat`; if Windows says
"Windows protected your PC", click "More info", then "Run anyway"). More in
[Install, in detail](#install-in-detail).

> While the repository is private, these downloads need you to be signed in
> to GitHub: install GitHub's [`gh`](https://cli.github.com) command and run
> `gh auth login` once, and the installers download through it.

> Upgrading from Chatty 0.2? Upgrade together: 0.3 moves files about a
> hundred times faster, and a 0.2 Chatty cannot talk to a 0.3 relay (or the
> other way round). Whoever is on the older one is told to upgrade. Your
> identity, contacts, invite codes and relay are kept as they are.

**2. The host sets up** (one of you). The installer starts Chatty's setup
(later, or on another computer, run `chatty`); answer three
questions: a username (Enter takes the one suggested), a passphrase (it locks your keys; nobody can
recover it for you), and an invite code: just press Enter. Then answer
**yes** to "Will you run the relay on this computer?". Chatty finds your
address, opens the relay's port on your router, prints **your invite
code** (a line starting with `chatty1.`), and opens the chat. The relay
runs inside the chat: friends can chat while you have Chatty open.

**3. Friends join.** The host sends their invite code to each friend
(chat, email, anything; it is not secret). Each friend runs `chatty`,
answers the same questions, and pastes the host's code at the third. Then
the two of you **call (or meet) and read your safety numbers aloud**:

- the friend's Chatty shows the host's safety number and asks whether it
  matches; then it connects and waits;
- the host's chat says "bob asks to join your relay"; the host presses
  Enter, picks "Let bob in", sees both safety numbers, and picks Yes if
  they match.

The friend is in a few seconds later: nothing more to send or type.

> ⚠️ Comparing safety numbers is the step that protects you. If someone
> swapped a key on its way, the numbers would not match: answer no.

**4. Chat.** From now on everyone just runs `chatty` and types their
passphrase. On the left are your chats: Home (your invite code, and every
notice), each contact, each group, with the number of messages you have
not read yet. Your only contact's chat is open at the start.

**No commands to remember: press Enter on an empty line** for the menu.
Pick with the arrow keys and Enter: talk to someone, send a file, add a
friend, let a friend in, show your invite code, compare safety numbers,
make a group, remove a contact. A yes-or-no question offers its answers
the same way, with "No" chosen at first, so Enter alone never agrees to
anything.

```
┌──────────────────────────────────────────┐
│ Chatty                                   │
│                                          │
│ ▸ Let dave in (asks to join your relay)  │
│   Talk to...                             │
│   Add a friend (paste their invite code) │
│   Show my invite code and safety number  │
│   ...                                    │
│   Quit Chatty                            │
└──────────────────────────────────────────┘
```

| Keys | Do |
|---|---|
| Enter | send to the chat that is open; on an empty line: the menu |
| Ctrl-N, Ctrl-P (or Alt-Down, Alt-Up) | open the next or previous chat |
| Tab | complete a command, a name, or a file after `/send` |
| Page Up, Page Down | read back, and return |
| Up, Down | what you typed before |
| F1 | help |
| Ctrl-Q (or Ctrl-D, Ctrl-C on an empty line) | leave |

Everything in the menu is also a command, if you prefer typing:

| Commands in the chat | Do |
|---|---|
| `/to bob` or `/to friends` | open a chat with a contact or group, then just type |
| `/msg bob hi`, `/msg friends hi` | send one message elsewhere, without leaving the chat you are in |
| `/send photo.jpg`, `/send bob photo.jpg` | send a file, to this chat or another |
| `/invite` | your invite code and safety number, to send to friends |
| `/accept`, `/accept bob` | let in a friend who asks to join your relay (after comparing safety numbers) |
| `/add chatty1....` | add a friend from their invite code (after comparing safety numbers) |
| `/verify bob` | show both safety numbers again |
| `/remove bob` | forget a contact (they can no longer log in to your relay either) |
| `/newgroup friends bob carol`, `/groupadd friends dave` | make a group, add to it |
| `/contacts`, `/help`, `/quit` | |

To chat with each other (not only with the host), two friends send each
other their invite codes (`/invite`) and add them with `/add`, comparing
safety numbers as before. Chatty keeps no history: what you read and
write is in memory only, and gone when you leave.

Like the rest of Chatty, the chat shows what a friend writes as plain text:
it cannot colour itself, move the cursor or change your screen. Your
terminal's own selection works in it, for copying an invite code or a
safety number (a code broken over two lines still works when pasted).

**Prefer a plain prompt?** `chatty chat --simple` keeps one line at the
bottom and prints messages above it, like a shell (better with screen
readers). When Chatty's input or output is not a terminal, say in a
script or Git Bash's terminal on Windows, it reads and prints plain lines.
`chatty help` lists the commands.

On Windows, use Command Prompt, PowerShell or Windows Terminal. Git Bash's
terminal may not let Chatty hide your passphrase as you type it (Chatty
then warns that it "may be echoed"); there, start it with `winpty chatty`.

**Files** of up to 1 GB are sent in the background while you keep
chatting (you can also drop a file onto the terminal after `/send `). A
file goes as fast as your and your friend's connections to the relay allow,
up to about 24 MB a second (a 25 MB photo album in a few seconds on a fast
line). Files your friends send you are saved into `Downloads/chatty`, in
a folder per friend, in your home folder (or `~/.chatty/received` if you
have no `Downloads`), readable only by you (see [Your files](#your-files) for Windows):

```
[20:16] bob sent photo.jpg (1.2 MB) → saved to /home/alice/Downloads/chatty/bob/photo.jpg
```

Chatty never opens or runs what it saves, and never replaces a file (a
second `photo.jpg` becomes `photo (1).jpg`). Saved files are marked as
downloaded from the internet (Windows' "mark of the web", macOS'
quarantine), so your system warns before opening them, and a file whose
type would run something when opened gets `_` added to its name
(`setup.exe` is saved as `setup.exe_`; Chatty says so). Open a file only if you
expected it, as with e-mail. To send or accept larger (or only smaller) files, start the
chat with `chatty chat --max-file-size 4000` (in MB; both of you need it).

## More

| Command | Does |
|---|---|
| `chatty invite` | print your invite code and safety number again |
| `chatty contacts`, `chatty remove-contact bob` | list or forget contacts (a removed friend can no longer log in to your relay) |
| `chatty group`, `chatty group create friends bob carol`, `chatty group add friends dave` | groups: local lists of verified contacts |
| `chatty add CODE` | add a friend from a terminal, as `/add` does in the chat |
| `chatty host` | make this computer the relay: finds your address, opens the port on your router, puts the relay in your invite |
| `chatty serve` | run the relay on its own, without chatting (see below) |
| `chatty relay` | show your saved relay; `chatty relay HOST --port N --fingerprint F` sets one |
| `chatty chat HOST [--port N] [--fingerprint F]` | chat on another relay just once (always TLS, checked by certificate authorities unless you give the fingerprint) |
| `chatty reanchor` | trust `store.json` again after restoring it from a backup on purpose |
| `chatty guard` | how Chatty's memory is protected; `chatty guard install` turns on the kernel guard (Linux; asks first, then asks for administrator rights with sudo), `chatty guard remove` turns it off |

Each member of a group should create the same group on their side. A group
label from someone who is not in *your* group of that name is shown as
`(unconfirmed)`.

**Your relay, in the chat or on its own.** If your relay is on this
computer (set up by `chatty host`, or at setup), `chatty` starts it when the
chat starts, and stops it when you leave. Each time, it asks your router
again (routers forget) and follows a changed address, as `chatty serve`
does. Your own chat connects to it on this computer, checking its pinned
certificate as friends do. If a relay already runs on its port (say,
`chatty serve` in another terminal), the chat just uses that one. For a
relay that runs while you are not chatting, say on a server, use `chatty
serve`: it also forgets your private key once started, which a chat cannot
(it needs the key to chat). A relay on its own cannot ask you to let
friends in, so there each friend sends you their invite code (their
Chatty prints it while it waits), and you add it with `chatty add CODE`.

To find your address, Chatty asks your router (with UPnP, which most home
routers have), which also **opens the relay's port** (7878) for your
friends, for an hour at a time, renewed while the relay runs. Only the
router your computer uses may answer (on Linux, the default gateway;
elsewhere an address on your own home network), and Chatty gives up on it
after 5 seconds. Chatty also asks a "what is my IP" service over HTTPS
(api.ipify.org, which sees your address as any website does): to check
what the router said (something on your network could pose as the router),
or instead of the router when it does not answer, and then tells you to
forward TCP port 7878 on your router to this computer yourself. If your public address changed,
Chatty saves the new one and prints the `chatty relay ...` line your
friends need. To use a name of your own instead (a domain name, or
`127.0.0.1` to try Chatty on one computer): `chatty serve --name
relay.example.org`.

**The relay.** `chatty serve` (or `chatty serve --name HOST`) uses TLS with a certificate of its
own, made on the first run and kept in `~/.chatty/relay/` (the private key
file is readable only by you; `--dir` puts it in another directory of its
own). On Windows, the first time, Windows asks whether `chatty.exe` may accept
connections: allow it, or friends cannot reach the relay. Friends' Chatty
remembers its SHA-256 fingerprint from the invite code. `--name` must be
the address your friends connect to: logins are signed for that name, so a
signature made for one relay is useless on any other. Other options:

- `--port N` (default 7878, or your relay's), `--host ADDRESS` to listen on (default all).
- Without `--name`: your relay on this computer, set up by `chatty host`
  (or setup), or set up then. Needs your identity and the relay's own
  certificate (not `--members` or `--tls-cert`).
- `--members members.json`: admit exactly the people in
  `{"alice": "<public key>", ...}` instead of your contacts. Needs no
  identity on the relay machine.
- `--tls-cert relay.crt --tls-key relay.key`: a certificate from a
  certificate authority (e.g. Let's Encrypt). Friends then set the relay
  without `--fingerprint`, and their system's authorities check it.

If the relay's certificate is ever replaced (say `~/.chatty/relay/` was
lost), every friend's Chatty refuses it until they set the new fingerprint
with the `chatty relay ...` line that `serve` prints, or add a fresh invite.

## Install, in detail

The installers (`install.sh`, and `install.ps1`, which `install.bat` runs)
do everything: get the program, put it on your PATH, and the first time
start Chatty's setup. Nothing outside your home folder is touched, and no
administrator rights are needed. They take the program from, in this order:

1. **the release archive they came in**: the `chatty` (`chatty.exe`) next
   to them. Releases are built and tested by GitHub Actions
   (`.github/workflows/release.yml`), with `--locked`;
2. **the latest release, downloaded** (or the one in `CHATTY_VERSION`, say
   `v0.3.0`): the archive for your computer, installed only if its SHA-256
   matches the release's `SHA256SUMS`. With GitHub's `gh` command installed
   and logged in, the download goes through it, so a private repository
   works too; otherwise `curl` or `wget` (on Windows, PowerShell itself);
3. **a build from source**, when there is no release for your computer, or
   always with `--source` (`install.bat /source`, `install.ps1 -Source`).
   The source next to the installer is used, or the latest is downloaded.
   On Linux (and deprecated macOS), Rust is installed for you if it is missing (with
   rustup, into `~/.cargo`, for you only); on Windows, install it yourself
   (below). It builds with `cargo build --release --locked`: every
   dependency is the exact version in `Cargo.lock`, whose checksums cargo
   checks on download, so a tampered mirror or a hijacked crate is
   refused. Running it again upgrades (only what changed is rebuilt).

Then, if the folder is not on your PATH yet, `install.sh` adds one line to
your shell's startup file (`~/.bashrc`, `~/.zshrc`, fish's `conf.d`, or
`~/.profile`; `--no-modify-path` leaves it alone and prints the line), and
`install.ps1` adds the folder to your own PATH in Windows' settings, and to
the PowerShell window it runs in. And the first time, run in a terminal,
they start `chatty`, whose setup asks three questions (`--no-setup`,
`-NoSetup` or `install.bat /quiet` skip that). Options go after `sh -s --`
when piping: `curl -fsSL .../install.sh | sh -s -- --source`.

To build from source by hand: `git clone https://github.com/Symantas/chatty`, then
`cd chatty && ./install.sh --source` (on Windows: download the
[ZIP](https://github.com/Symantas/chatty/archive/refs/heads/main.zip),
unpack it, and run `install.bat /source` in a terminal in it).

| | Windows (`install.bat`) | Linux (`install.sh`) |
|---|---|---|
| Rust (source builds only) | `cargo` on PATH, or `%USERPROFILE%\.cargo\bin` (or `%CARGO%`) | `cargo` on PATH, or `~/.cargo/bin` (or `$CARGO`) |
| build (source builds only) | `%LOCALAPPDATA%\chatty\build` | `~/.local/share/chatty/build` |
| `chatty` command | `%LOCALAPPDATA%\chatty\bin\chatty.exe`; that folder is added to your own PATH | `~/.local/bin/chatty` |
| uninstall | delete `%LOCALAPPDATA%\chatty`, and that folder from your PATH (Settings, "Edit environment variables for your account") | delete `~/.local/share/chatty` and `~/.local/bin/chatty`, and the line marked "Chatty" in your shell's startup file |

`install.bat` runs `install.ps1` (Windows does not run PowerShell scripts
by default; it allows this one for that run) and keeps its window open at
the end; `install.bat /quiet` does not wait (nor start the setup), for scripts. Your identity and
contacts stay in `~/.chatty` (`%USERPROFILE%\.chatty` on Windows) when you
uninstall. Upgrading from Chatty 0.1 (written in Python) replaces its
`chatty` command and deletes its Python environment; your identity,
contacts and relay are kept and read as they are. (The network protocol
of 0.3 is new: see the note in the [Quick start](#quick-start).)

Building from source needs a C compiler besides Rust (for the TLS library's
cryptography): on Linux `build-essential` or your distribution's `gcc`, on
(deprecated) macOS `xcode-select --install`, on Windows the Visual Studio C++ build
tools that `rustup-init.exe` offers. By hand, that is:

```sh
cargo build --release --locked
target/release/chatty --help
```

For rollback protection (see [How it works](#how-it-works)), Chatty uses
your OS keyring: the Windows Credential Manager, the macOS Keychain, or on
Linux the Secret Service (GNOME Keyring or KWallet). Windows and macOS
always have one. A Linux computer without one (a server, say) works just
the same, without rollback protection: Chatty says so every time it asks
for your passphrase. A keyring that is there but locked, or whose unlock
prompt you dismissed, is not the same as none: Chatty then refuses to open
your contact list rather than skip the check. `CHATTY_NO_KEYRING=1` turns
the keyring off on purpose (for tests, or a headless machine whose keyring
would only prompt).

### Your files

On Linux and macOS, `~/.chatty` and the folder received files go to are
readable only by you (mode 0700), and so is each file in them (0600).
Each time you unlock, Chatty checks that `~/.chatty`, your key file and
`store.json` belong to you and are not symbolic links (it refuses them
otherwise); if other users could open them, it makes them private again
and warns you, since your sealed key may have been copied.
Windows has no such modes: there a file is as private as the folder it is
in, and your user folder (`C:\Users\you`, where `.chatty` and `Downloads`
are) is open only to you, Windows itself and the computer's
administrators. So on Windows keep Chatty's folders in your user folder:
`--home`, `CHATTY_HOME` or `serve --dir` somewhere else, say `D:\`, may
be readable by everyone who uses the computer (Chatty warns when the
home's access list lets in anyone else, but changes nothing).

`store.json` is encrypted with a key derived from your identity, so even
someone who can read your files does not learn who your friends are. A
`store.json` from an earlier Chatty is encrypted the first time you
unlock, after which earlier versions of Chatty can no longer read it.

Received files stay at most a minute unfinished as hidden
`.chatty-XXXXXX.part` files; any that a crash left behind are deleted the
next time a chat starts.

## How it works

1. **Identity.** Everyone has an Ed25519 signing key pair. The private key is
   sealed with ChaCha20-Poly1305 under a key derived from your passphrase with
   **scrypt**. scrypt is memory-hard, so each passphrase guess costs an
   attacker about 128 MiB of RAM.
2. **Handshake.** For each conversation, both sides make a fresh *ephemeral*
   X25519 key and **sign** it with their identity key, in three messages:
   the initiator's key (*init*), the friend's key together with the
   initiator's (*reply*), and the initiator signing both again
   (*confirm*). You check every signature against the key you verified in
   step 3 of the quick start, so a man-in-the-middle cannot produce them.
   Each side starts using the new session only once the friend has signed
   *its own* fresh key: an old or delayed handshake message, replayed by a
   relay at any time (even after a restart), is answered at most, and never
   replaces a working session. Every signature also covers the relay's name
   (as checked at login), both usernames, both identity keys and the
   protocol version, so a handshake made on one relay, or for another pair
   of names, is refused everywhere else. A late but genuine answer is
   ignored quietly; only a signature that does not verify gives the
   "Someone may be impersonating them" warning. If both of you start at
   once, the side whose identity key sorts lower stays the initiator and the
   other answers it.
3. **Session keys.** X25519 gives both sides the same shared secret, and
   HKDF-SHA256 turns it, with a hash of everything the handshake signed,
   into one key per direction. The ephemeral keys are
   thrown away afterwards (**forward secrecy**): stealing your identity key
   later does not unlock old conversations. A session in use is **re-keyed**
   with a fresh handshake after 100 messages or 10 minutes (a routine
   re-key waits until your friend has picked up the previous one, so quick
   re-keys in a row never mistake messages in flight for lost ones), so someone who
   copied the session keys (say, from a memory dump) can read along only
   until then (**post-compromise security**). If your friend does not answer
   a re-key within a minute, you are warned and the next message tries
   again. Messages already on their way are not lost: your friend keeps
   sending in the old session until your confirmation arrives, so when you
   started the re-key the old session still *receives* until the first
   message in the new one arrives, or for 30 seconds (so stolen old keys
   could still forge a message in that window), but is never used to send
   again. When your friend started it, they switched before confirming, so
   the old session is dropped at once.
4. **Messages.** Each message gets its own key from a one-way **hash
   ratchet** and is encrypted with ChaCha20-Poly1305. Before encryption it is
   **padded** to one of a few fixed sizes (256 bytes for anything short, up to
   256 KiB), so the relay cannot tell a quick "ok" from a long story by its
   length. Every part of a file fills the largest size, the last one too. The authentication tag covers the sender, recipient and a
   counter, so tampering, redirection and **replays** are all rejected. A jump in the counter means the relay
   withheld messages, and you are warned. If the relay instead forces a
   re-key (which restarts the counter), you get a "could not decrypt ...
   may have been lost" warning, and the first message of the new session
   says how many were sent in the old one, so you are told exactly how many
   "were never delivered".
5. **Delivery confirmation.** No later message reveals that the relay
   withheld the *last* ones, so every message also acknowledges what has
   arrived so far (inside the encryption, invisible to the relay). If your
   friend has nothing to say, their Chatty sends an acknowledgement of its
   own after 2 seconds (or when it quits), padded like any message. If a message you sent is
   not acknowledged within a minute, you see "N message(s) to bob not
   confirmed delivered", and Chatty re-keys the session so that the
   accounting starts afresh. That is a suspicion, not a proof: a friend
   whose computer went to sleep looks the same. Messages still waiting for
   a first handshake are reported the same way ("not sent yet"), and so are
   unconfirmed messages when your friend's Chatty restarts and cannot vouch
   for the old session.
6. **Groups** send a separately encrypted copy to each member over the
   pairwise sessions. The group name travels *inside* the encryption, and
   there is no shared group key that could leak.
7. **Relay.** You log in by signing a random challenge together with the
   relay's name, and only if that name is the address you dialed, so one
   relay cannot pass your login on to another. The relay stamps the
   authenticated sender on every message, so it cannot be spoofed by other
   users. The connection uses TLS 1.3 (only: older versions are refused,
   both ways). A relay's own self-signed certificate (a server certificate,
   not a certificate authority) is
   **pinned** like an SSH host key: your Chatty knows its SHA-256
   fingerprint (from an invite code or `chatty relay`) and compares it right
   after the TLS handshake, before sending a single byte, so a machine that
   takes over the relay's address never even sees your login. By default
   the relay admits only its operator and the operator's verified contacts,
   read from the operator's signed contact list at every login: a friend
   added with `chatty add` can log in at once, and a removed one is refused
   at their next login; one already connected is disconnected within about
   20 seconds (the relay asks the list again every 10 seconds about
   everyone it remembers, and acts on two misses in a row).
   While that list cannot be trusted (edited, rolled back), the relay
   admits nobody and logs why; it keeps running, so fixing the list brings
   it back. Once started, `chatty serve` forgets the operator's private
   key: it only needs the public key to check the list. (A relay running
   in the host's chat shares its process with the chat, which keeps the key
   to chat; your own chat reaches it on this computer, and checks its pinned
   certificate before logging in, as friends do.)
   **Joining.** The relay turns a stranger away only after checking their
   login signature, so it knows they hold the key they logged in with.
   A relay in the host's chat keeps that name and key as a request to join,
   and `/accept` adds exactly that key, once the host has answered that the
   safety numbers match. This is the same trust as an invite code sent by
   e-mail: the key is believed only because the numbers matched on a call.
   Anyone can knock, so only the latest 20 requests are kept, and notices
   are shown at most a few times a minute: strangers cannot flood your chat.
   A request never replaces a contact's key (`/accept bob` for a different
   key than bob's is refused).
8. **Files** travel inside ordinary messages, in parts of 252 KiB, so they
   are encrypted, padded, acknowledged and re-keyed like everything else.
   The last part carries the SHA-256 of the whole file. Only files from
   verified contacts are accepted, at most 3 at once from each, none larger
   than 1 GB (or `--max-file-size`), and none that would leave less than
   1 GB free on your disk. The parts must add up to the size the
   first one announced and arrive in order; they are written to a private
   temporary file, not kept in memory, and the file only gets its name
   once the checksum matches, marked as coming from the internet (Windows'
   Zone.Identifier, macOS' com.apple.quarantine) before it gets its name.
   The name your friend's Chatty sent is reduced to a plain file name in
   that friend's own folder: no folders (`../`), no leading dot (hidden
   files) or `-`, no control or invisible characters (which could hide the
   real extension or make two names look alike; names are also Unicode
   normalised), no runs of spaces (which could push `.exe` out of sight),
   not too long. Types that run something when opened (programs, scripts,
   shortcuts such as `.lnk`, `.url` or `.library-ms`, installers, disk
   images, documents with macros) get `_` appended, and names Windows acts
   on by themselves (`desktop.ini`) a `_` in front. A file is refused unless
   it fits on the disk with 1 GB to spare, counting what files already on
   their way will still take, and its space is set aside when it starts;
   each friend may send at most 500 files or 20 GB an hour, and refusals
   are told at most five a minute per friend. An unfinished file is deleted after a minute
   without a new part, when its sender goes offline or is removed from
   your contacts, and when you leave the chat. A sender keeps at most 8
   parts to each recipient on their way without confirmation, and the
   recipient confirms every other part as it arrives: so a file goes as
   fast as the slower of the two connections allows, yet never piles up in
   the relay (where a part that does not fit bounces back to its sender). At
   most 100 parts a second are sent, so a big file never runs into the
   relay's rate limit, and your messages keep flowing meanwhile.
9. **Invite codes** are `chatty1.` plus, in base64, your username, public
   key and relay (name, port, certificate fingerprint), with a 4-byte
   checksum so a mistyped or truncated code is refused. They are public,
   like a public key, and grant nothing: what makes the key trustworthy is
   the safety number you compare. The relay part is not covered by the
   safety number, so Chatty shows it, saves it only if you have no relay
   yet, and asks before replacing the one you have (`--yes` never does).
10. **Your contact list** (`store.json`) is signed with your identity key,
   then encrypted (XChaCha20-Poly1305) with a key derived from it, so the
   file shows nobody's name. Anyone who edits it without your passphrase,
   for example to swap a friend's key for their own, is detected. The signature is only checked
   against your *decrypted* identity, so every command that reads or changes
   the store (`invite` and `contacts` included) asks for your passphrase.
   A running chat checks the list for every message and command: after
   `chatty remove-contact` in another terminal, nothing more is sent to or
   accepted from that key, and a list tampered with mid-chat counts as empty.
   (The checked list is kept, and the file read again only when it
   changed or once a second, so this stays cheap.)
   Your relay (address and pinned certificate) is kept in the same signed
   file, so it gets the same protection: nobody can point your Chatty at
   another relay by editing a file.
   Every save also increments a **version** inside the signed file, and the
   newest version and file hash are remembered in your **OS keyring**
   (where there is one, see [Install, in detail](#install-in-detail)). A signed but older copy of `store.json`, or a
   different copy with the same version, is refused: it could bring back a
   contact you removed. If you restored a backup on purpose, run
   `chatty reanchor` (it asks you to confirm, and for your passphrase).
   If the copy is exactly one change behind, the likely cause is a power
   cut that lost your last change: Chatty says so (reanchor, then redo
   it); saves now also flush the folder (Unix) or move write-through
   (Windows), which makes that rare. A running chat checks the keyring
   whenever the file changes and at least once a second (a copy put back
   mid-chat is caught at once), and remembers the newest copy it has seen
   even without a keyring. Only one Chatty changes the store at a time
   (`store.lock`); a change is refused if that lock cannot be taken.

All cryptography comes from widely used, audited Rust libraries: the
[RustCrypto](https://github.com/RustCrypto) and
[dalek](https://github.com/dalek-cryptography) crates for the end-to-end
encryption, and [rustls](https://github.com/rustls/rustls) with
[aws-lc-rs](https://github.com/aws/aws-lc-rs) for TLS, which prefers the
post-quantum hybrid key exchange X25519MLKEM768 where both ends support
it. Nothing is hand-rolled.

**Why Rust.** Chatty 0.1 was written in Python; 0.2 is the same program
rewritten in Rust, with the same files, invite codes and protocol. Rust
rules out whole classes of bugs at compile time (buffer overflows,
use-after-free, data races between threads), and the crate forbids
`unsafe` code everywhere but in a few small, commented blocks: the system
calls that harden the process and mark received files, and the allocator
that wipes freed memory (see Threat model).
Integer overflow is checked in release builds too, and a panic aborts
rather than leave a half-updated state behind. Secret keys, passphrases
and session keys are overwritten in memory as soon as they are dropped
([`zeroize`](https://docs.rs/zeroize)), which Python could not do. That is
best effort: the hashing libraries do not wipe their own internal state
(HMAC and HKDF keep keyed blocks), and the compiler may leave copies in
registers or on the stack. The JSON
the relay and your friends send is parsed strictly (no duplicate keys, no
`NaN`, bounded nesting), and every message type is checked field by field
before use.

## Threat model

**Chatty protects against:**

- anyone reading messages in transit, **including the relay operator**;
- modified, forged, redirected or replayed messages, and replayed, delayed
  or moved handshakes: an old handshake message (even one from before a
  restart, or with a leaked ephemeral key) never starts a session, and one
  made on another relay or for other usernames is refused;
- man-in-the-middle key substitution, *if you verified safety numbers*;
- strangers using your relay (only you and your contacts, or `--members`,
  may log in), or logging in as you, even a malicious relay that forwards
  your login to another relay;
- someone who takes over your relay's address (DNS, network): with a pinned
  certificate your Chatty refuses to talk to it at all;
- oversized or malformed data. Frames are capped at 512 KiB before any memory
  is allocated (4 KiB until a connection has logged in), every field is
  strictly validated, and control characters (terminal escape injection)
  are refused, and filtered again as anything is written to your terminal;
  colours on your screen come only from Chatty, never from what a friend
  writes. Every parser of outside input is fuzzed in the test suite;
- files that try to escape their folder, hide, replace your files, fill
  your memory, or arrive damaged or changed (see "Files" above);
- flooding and resource exhaustion. Strangers cannot crowd your friends
  out: connections that have not logged in have a small pool of their own
  (32, at most 4 from one network, an IPv4 /24 or IPv6 /64), and when it is
  full the oldest one is closed to make room, so holding connections open
  gains nothing; each network may open 5 connections a second (10 at
  once); the TLS handshake and the login share one 5-second deadline; and
  the member list is read off to the side, one lookup at a time, so slow
  lookups for strangers delay neither friends already known to the relay
  nor anyone's messages. Each user has a rate limit (200 messages a
  second) and a login limit (one every 2 seconds) that reconnecting does
  not reset; there are idle timeouts and parsing that costs time in
  proportion to the input. A slow client cannot stall the relay or fill its
  memory: at most 8 MiB is queued for each client (half of it from any
  one sender) and 256 MiB for all of them together; past that, messages
  bounce and their senders are told, and the recipient stays connected (a
  friend cannot get another disconnected). A client whose connection takes
  nothing for 30 seconds is dropped. Refused connections are logged a few
  at a time, then counted, and the log never waits for a slow terminal.
  A friend who sends to someone offline learns only that: the relay
  answers the same for a username that is not a member at all. Someone
  who shares your network (your /24) can still use up its limits, and so
  keep you from connecting while they do;
- a relay that deletes messages in the middle of a conversation (you get a
  warning, even if it also forces a re-key), or holds back the last ones
  (your messages stay "not confirmed delivered"). Its claim that a friend
  went offline is only believed so far as to stop sending: it cannot erase
  the evidence of what it withheld;
- a relay that floods your Chatty with forged messages (at most 64 wait to
  be handled, then Chatty stops reading; one warning per friend every 10
  seconds), or stops reading what you send (the connection is given up
  after 30 seconds instead of freezing Chatty). What a relay says in an
  error is shown as its unverified word;
- someone who can write your files but does not know your passphrase and
  tries to swap a friend's key or replace your whole contact list (the store
  refuses to unlock, and `invite` never shows a key that is not yours), or,
  with an OS keyring, puts back an older copy of it;
- a stolen laptop, as long as your passphrase is strong.

**Chatty does not protect against:**

- **Your home address.** A relay on your computer is reached at your
  public IP address, so everyone with your invite code learns it (roughly
  where you are, and your internet provider). The port it opens on your
  router lets anyone on the internet knock; only your contacts can log in.
- **Metadata.** The relay knows who talks to whom, when, and how many
  messages. Padding hides a message's exact length, but not its size bucket.
  TLS (on by default) hides this from the network, but not from the relay
  itself. A file shows as a run of full-size messages, so the relay sees
  that a large transfer happens and roughly how large it is (to within
  252 KiB), though not the file's name, type or content.
- **What a friend sends you.** Chatty checks that a file comes from your
  friend and arrived exactly as sent, not that it is harmless: a friend
  whose computer is infected can send you malware. Chatty never opens it;
  think before you do.
- **A compromised device.** Malware running as you can log your keystrokes
  (including your passphrase), read keys from memory, read the screen, or
  replace Chatty's own code. No application can defend against that. Keep
  your OS updated, use full-disk encryption, and only install Chatty from a
  source you trust. `Cargo.lock` pins every dependency to an exact version
  and checksum, and every build uses `--locked`, so a package
  cannot be swapped on the way to you; that does not stop a malicious
  release that was pinned on purpose. A downloaded release is checked
  against the release's own `SHA256SUMS`: that catches a damaged download,
  not a compromised GitHub account; if that worries you, build from source
  (`./install.sh --source`) from a commit you checked. CI runs `cargo audit` against
  `Cargo.lock` for known vulnerabilities. Nothing can stop a friend from taking a screenshot.
  Re-keying only heals after a one-off theft of *session* keys, and only
  once the re-key completes: a relay can hold back the handshake, and then
  the old session stays in use (messages keep flowing; you are warned after
  a minute). Someone who has your unlocked identity key can simply run new
  handshakes as you.
- **Skipped verification.** If you add a contact without comparing the safety
  number (or with `--yes`), you are trusting whoever handed you the key.
- **A forged relay in an invite.** The safety number covers the key in an
  invite code, not the relay in it. Someone who changes the code on its way
  to you but leaves the key alone passes the check, and can point you at a
  relay of their choosing (saved if you have none yet; otherwise you are
  asked). That relay sees who you talk to and when, and can drop messages,
  but cannot read or forge them. If in doubt, compare `chatty relay` with
  the host.
- **The relay machine.** Its TLS private key sits unencrypted (readable only
  by you; see [Your files](#your-files)) in `~/.chatty/relay/`; whoever copies it can pose as the relay,
  which again means metadata and dropped messages, not content. A relay
  admitting your contacts reads your contact list while it runs; run it
  where you would run Chatty anyway, or use `--members` on a separate
  machine or account.
- **Message history.** There is none on purpose. Messages exist only in your
  terminal while Chatty runs. Files you receive are saved, of course: they
  stay in your Downloads folder until you delete them.
- **Denial of service by the relay.** A malicious relay can always drop
  messages. A gap in the middle is proven, but when it holds back
  everything from some point on, you only get "not confirmed delivered"
  after a timeout: it cannot be told apart from a friend going offline
  without saying so. Acknowledgements only cover messages with nothing
  missing before them, so after a gap your messages from that point on are
  reported "not confirmed delivered" once, even those that did arrive;
  then the re-key restores confirmations.
- **Timing.** Acknowledgements are padded like messages, but their timing
  tells the relay that a message was received about two seconds earlier.
- **Rolling back your contact list, without a keyring or against malware.**
  Without an OS keyring (you are warned), someone who saved an old copy of
  your signed `store.json` could put it back while Chatty is not running,
  for example to restore a contact you removed (a running Chatty remembers
  the newest copy it has seen). The keyring stops restored backups, sync conflicts
  and old disk images, but malware running as you can usually rewrite the
  keyring as well, and moving `~/.chatty` to another path starts over. Keep
  `~/.chatty` out of shared or synced folders.
- **Secrets in memory.** Chatty wipes keys from memory once it no longer
  needs them, but while a chat runs they are in memory by necessity. Three
  layers protect them there (`chatty guard` shows which are on):
  1. **Out of reach of your other programs.** Before asking for your
     passphrase (and a relay, before making or loading its TLS key), Chatty
     turns off core dumps and, on Linux, marks itself non-dumpable (like
     `ssh-agent`), so other programs running as you cannot attach a debugger
     or read its memory. On Windows it narrows its own access list instead
     (other programs of yours may only see, wait for and end it, as KeePassXC
     does), forbids code generated at run time (Arbitrary Code Guard) and
     refuses hook and AppInit DLLs and DLLs from network shares; on macOS it
     denies debuggers (`PT_DENY_ATTACH`). On Linux it also refuses to unlock
     while a debugger or tracer is already attached. Your identity
     key sits on a page of its own between two guard pages, locked in RAM (never
     swapped), left out of dumps and child processes, and unreadable except for
     the moment Chatty signs with it. Copies of secrets that libraries make
     (scrypt's buffers, the input line that held your passphrase) are wiped
     too: every block of memory Chatty frees is overwritten with zeros first
     (about 5% more CPU time when sending files).
  2. **Tampering noticed.** A watchdog checks every two seconds, without any
     driver, for:
     - a debugger attached to Chatty;
     - **known memory tools running anywhere on the computer** (Cheat Engine,
       x64dbg, WinDbg, IDA, ReClass, System Informer, Frida, GDB, strace,
       scanmem and others), even ones not touching Chatty yet; add your own
       with `CHATTY_EXTRA_KNOWN_TOOLS=name1,name2` (it can only add to the
       list);
     - **another process holding Chatty's memory open**: on Linux an open
       `/proc/<chatty>/mem`, on Windows a handle to Chatty with memory read,
       write or thread-creation access (from processes running as you);
     - **injected code**: executable memory no file backs, libraries loaded
       from outside the system folders and Chatty's own folder, and on Windows
       threads started outside any loaded module;
     - **changed code**: the code of Chatty and of every library it loaded
       (system libraries and DLLs too) is hashed and compared on each check,
       and on Linux also
       compared at start with the files on disk, so a hook put in before
       Chatty started watching is caught too;
     - changes to the identity key (it carries a keyed hash).

     On any of these, Chatty wipes its keys and stops with status 70: a memory
     tool running at the same time as Chatty is treated as an attack, even if
     you started it for something else. Before unlocking your keys it also
     names code preloaded into it (`LD_PRELOAD`, `/etc/ld.so.preload`) and asks
     whether to go on. To debug Chatty on purpose, set
     `CHATTY_ALLOW_DEBUGGING=1` (it allows unlocking under a debugger, lets
     debuggers attach on macOS, and turns off the debugger, tool, open-memory
     and code-change checks; the injected-code and key checks stay).

     Limits: a renamed tool gets past the name list (the other checks look for
     what such tools do instead); an administrator (root) can hide from or
     switch off any check that runs as you; and security software, screen
     overlays or recorders that inject into every program, Task Manager or
     Process Explorer run as administrator, or Windows hotpatching a system
     DLL, can look like tampering and stop Chatty. On
     Windows there is no kernel-level protection: that needs a driver signed
     by Microsoft (see layer 3).
  3. **The kernel guard (ring 0, Linux, optional).** Layers 1 and 2 run as
     you, so an administrator (root), or malware that became one, can still
     read Chatty's memory. `chatty guard install` loads a small eBPF program
     into the kernel itself, as anti-cheat drivers like Riot Vanguard do, but
     checked by the kernel before it runs, so it cannot crash the system.
     While it is on, the kernel refuses every other process, root included,
     that tries to debug Chatty or read or write its memory (ptrace,
     `/proc/<pid>/mem`, `process_vm_readv`/`writev`, and the rest). Chatty
     says what the guard does and asks before loading it; it then asks for
     administrator rights through `sudo`, so you type your password into sudo,
     not Chatty. It changes no files and is gone at the next restart
     (`--boot` keeps it, with a systemd service, and only for a Chatty that only
     root can change), or with `chatty guard remove`. It needs a kernel with
     BPF LSM on (`bpf` in `/sys/kernel/security/lsm`; many distributions
     need `lsm=...,bpf` added to the kernel command line). Windows would need
     a kernel driver signed by Microsoft, which Chatty does not have; macOS
     allows no third-party kernel code.

  What none of this stops: malware that logs your keystrokes, reads your
  screen, or replaces the Chatty program before you start it; an administrator
  who unloads the guard first (`chatty guard status`, as root, lists the
  attempts it refused), or who loads their own kernel code (a kernel module,
  or eBPF tracing that reads process memory). On Windows and macOS, an
  administrator can read Chatty's memory. And a crash on Windows writes a memory
  dump only where crash dumps were turned on (Windows Error Reporting's LocalDumps).

## Development

```sh
cargo test                       # every test, in a few seconds
cargo clippy --all-targets       # lints
cargo fmt                        # formatting (rustfmt.toml)
cargo build --release --locked   # the program, in target/release/chatty
sudo cargo test guard            # the kernel guard's test loads it for real: needs root and BPF LSM
bpf/build.sh                     # after changing bpf/chatty_guard.bpf.c (needs clang)
sudo bpf/check.sh                # tests the guard's code where the kernel refuses LSM programs (needs libbpf-dev)
```

GitHub Actions runs the tests on Linux and Windows, with the newest
stable Rust and the oldest supported (1.89), checks lints and formatting,
and installs Chatty with `install.bat` and `install.sh`, from source and
from a release archive (`.github/workflows/tests.yml`).

**Releasing is automatic:** raise `version` in `Cargo.toml` and merge it
into `main`. `.github/workflows/release.yml` then tags `v<version>`, builds
the ready-made programs for Linux (x86-64, ARM64; static) and Windows
(macOS is deprecated: none is built), tests them, and publishes them in a release
with their `SHA256SUMS`; the one-command installers pick it up at once.
(Pushing a tag `v<version>` by hand does the same.) `tests/cli.rs` runs the quick start with
the real `chatty` program in separate processes, `tests/client.rs` runs
clients against a real relay (and against malicious ones), and
`tests/server.rs` the relay's limits. Unit tests sit next to the code they
test. Try a real install into a throwaway home with
`HOME=$(mktemp -d) sh install.sh --source`. How fast a file travels
through a real relay, optionally with a round-trip time added between each
client and the relay:

```sh
CHATTY_BENCH_MB=25 CHATTY_BENCH_RTT_MS=50 cargo test --release --test throughput -- --ignored --nocapture
```

| Module               | Responsibility                                                       |
|----------------------|----------------------------------------------------------------------|
| `src/crypto.rs`      | identities, signed handshake, ratcheting encrypted sessions, key file |
| `src/json.rs`        | strict JSON: no duplicate keys, no `NaN`, bounded nesting             |
| `src/protocol.rs`    | strict message types and framing                                      |
| `src/keystore.rs`    | identity, pinned contacts, groups and relay on disk (signed), rollback anchor |
| `src/server.rs`      | the relay: login, routing, rate and resource limits                   |
| `src/chats.rs`       | `Conversation` (direct or group), and the encrypted, padded body       |
| `src/files.rs`       | file sharing: file parts, safe file names, the inbox that saves files |
| `src/client.rs`      | login (with certificate pinning), sessions on demand, outbox, re-keying, delivery accounting |
| `src/invite.rs`      | invite codes: encoding, strict parsing                                |
| `src/tls.rs`         | the relay's self-signed certificate, its fingerprint, and pinning     |
| `src/hosting.rs`     | finding your address and opening the relay's port (UPnP)              |
| `src/cli.rs`         | commands, guided setup, relay allowlist and the interactive `ChatShell` |
| `src/app.rs`         | the full-screen chat app (ratatui)                                    |
| `src/screen.rs`      | styled lines, the simple line-editing screen, and plain lines         |
| `src/logging.rs`     | the relay's log                                                       |
| `src/hardening.rs`   | no core dumps, not ptrace-able; on Windows a narrowed access list and mitigation policies |
| `src/locked.rs`      | secrets in guarded memory: guard pages, locked, unreadable between uses, tamper tag |
| `src/integrity.rs`   | the tamper watchdog: debuggers, code hashes, injected code, key tags; wipe and stop |
| `src/guard.rs`       | the kernel guard: loads, pins and removes the eBPF LSM program (Linux)  |
| `bpf/`               | the kernel guard's source (`chatty_guard.bpf.c`), `build.sh` to rebuild `src/guard/chatty_guard.bpf.o`, and `check.sh` to test it with libbpf on kernels that refuse LSM programs |

## Security

Found a vulnerability? Please report it privately, as
[SECURITY.md](SECURITY.md) describes, not in a public issue.

## License

Chatty is licensed under the [Apache License 2.0](LICENSE).
