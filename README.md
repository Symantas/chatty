# Chatty

End-to-end encrypted command-line chat for you and your friends.

Messages are encrypted on your computer and can only be decrypted on your
friends' computers. The relay server that passes them along sees only
scrambled bytes. It cannot read, change or forge a message without being
detected.

```
[20:14] bob: pizza at 8?
[20:15] [friends] carol: I'm in
to bob> see you there
```

## Quick start

You need [Python](https://www.python.org/downloads/) 3.10 or newer, and
one friend with a computer the others can reach (a small server, or a home
computer with port 7878 forwarded) to run the relay. Chatty works the same
on Windows, macOS and Linux.

**1. Install** (everyone):

| Windows | Linux and macOS |
|---|---|
| Download Chatty ([ZIP](https://github.com/Symantas/chatty/archive/refs/heads/main.zip)) and unpack it. | `git clone https://github.com/Symantas/chatty` |
| Double-click `install.bat` in the unpacked folder. | `cd chatty && ./install.sh` |
| Open a new terminal (Command Prompt or PowerShell). | If it says `~/.local/bin` is not on your PATH, run the line it prints. |
| Type `chatty` | Type `chatty` |

On Windows, if Windows asks whether to run `install.bat`, choose to run it
(if it says "Windows protected your PC": click "More info", then "Run
anyway").
Chatty needs the standard (64-bit) Python from python.org there.

**2. Set up** (everyone): run `chatty` and answer three questions: a
username (lowercase letters, digits and `_`), a passphrase (it locks your keys; nobody can recover it for you),
and a friend's invite code if you already have one (just press Enter if
not). Without one, Chatty asks whether you will **run the relay** on this
computer; the host answers yes (see step 3). At the end Chatty prints
**your invite code**, a line starting with `chatty1.`.

**3. Start the relay** (one person, the host). If you said yes in step 2
(or ran `chatty host` later), Chatty has already found your address and
put it in your invite code. Start it, and leave it running:

```sh
chatty serve
```

It asks for your passphrase and prints your invite code: send friends this
one. Only you and the friends you add can log in. Chat in another terminal
with `chatty`.

To find your address, Chatty asks your router (with UPnP, which most home
routers have), which also **opens the relay's port** (7878) for your
friends; nothing leaves your network for this. If the router does not
answer, Chatty asks a "what is my IP" service (api.ipify.org, which sees
your address as any website does) and tells you to forward TCP port 7878 on
your router to this computer yourself. `chatty serve` asks the router again
each time it starts (routers forget), and if your public address changed
it saves the new one and prints the `chatty relay ...` line your friends
need. To use a name of your own instead (a domain name, or `127.0.0.1` to
try Chatty on one computer): `chatty serve --name relay.example.org`.

**Or make it always on:** `chatty-relay install` (see
[An always-on relay](#an-always-on-relay)) runs the relay in the background
from then on, even after a restart, and keeps the computer from sleeping.

**4. Swap invite codes and compare safety numbers.** Send your invite code
to each friend (chat, email, anything; it is not secret), and add theirs:

```sh
chatty add chatty1.BWJvYm...
```

It shows your friend's safety number and asks whether you compared it:
**call them (or meet) and read the numbers aloud** (yours is printed with
your invite code, and by `chatty invite`). Answer yes only if they match.
Friends learn the relay from the host's invite code; the host adds each
friend's code the same way, while the relay runs.

> ⚠️ Comparing safety numbers is the step that protects you. If someone
> swapped a friend's key on its way to you, the numbers would not match.

**5. Chat:** run `chatty`. With one contact you can just type; otherwise
pick someone with `/to bob`.

| In the chat                   | Does                                     |
|-------------------------------|------------------------------------------|
| `/to bob` or `/to friends`    | pick a contact or group, then just type  |
| `/msg bob hi`                 | one direct message                       |
| `/group friends hi`           | one group message                        |
| `/send photo.jpg`             | send a file to whoever you talk to       |
| `/send bob photo.jpg`         | send a file to a contact or group        |
| `/verify bob`                 | show both safety numbers again           |
| `/contacts`, `/help`, `/quit` |                                          |

The prompt shows who you are talking to. New messages appear above the
line you are typing, never in the middle of it, with names, notices and
warnings in colour. Up and down recall what you typed; Ctrl-D, Ctrl-C or
`/quit` leave. (When Chatty's input or output is not a terminal, say in a
script or Git Bash's terminal on Windows, it reads and prints plain lines
instead.) `chatty help` lists the commands.

On Windows, use Command Prompt, PowerShell or Windows Terminal. Git Bash's
terminal may not let Chatty hide your passphrase as you type it (Chatty
then warns that it "may be echoed"); there, start it with `winpty chatty`.

**Files** of up to 25 MB are sent in the background while you keep
chatting (you can also drop a file onto the terminal after `/send `). A
file takes a while, to stay within what the relay allows: about 9 seconds
per MB (times the number of members for a group). Files your friends send you are saved into `Downloads/chatty` in
your home folder (or `~/.chatty/received` if you have no `Downloads`),
readable only by you (see [Your files](#your-files) for Windows):

```
[20:16] bob sent photo.jpg (1.2 MB) → saved to /home/alice/Downloads/chatty/photo.jpg
```

Chatty never opens or runs what it saves, and never replaces a file (a
second `photo.jpg` becomes `photo (1).jpg`). Open a file only if you
expected it, as with e-mail. To send or accept larger files, start the
chat with `chatty chat --max-file-size 100` (in MB; both of you need it).

To chat with each other, friends must also add each other's invite codes,
and the host must have added all of them.

## More

| Command | Does |
|---|---|
| `chatty invite` | print your invite code again |
| `chatty contacts`, `chatty remove-contact bob` | list or forget contacts (a removed friend can no longer log in to your relay) |
| `chatty group create friends bob carol`, `chatty group add friends dave` | groups: local lists of verified contacts |
| `chatty host` | make this computer the relay: finds your address, opens the port on your router, puts the relay in your invite |
| `chatty relay` | show your saved relay; `chatty relay HOST --port N --fingerprint F` sets one |
| `chatty chat HOST [--port N] [--fingerprint F \| --no-tls]` | chat on another relay just once (TLS, checked by certificate authorities unless you give the fingerprint) |
| `chatty whoami`, `chatty init NAME`, `chatty add-contact NAME KEY` | the manual way: raw public keys instead of invite codes |
| `chatty reanchor` | trust `store.json` again after restoring it from a backup on purpose |

Each member of a group should create the same group on their side. A group
label from someone who is not in *your* group of that name is shown as
`(unconfirmed)`.

**The relay.** `chatty serve` (or `chatty serve --name HOST`) uses TLS with a certificate of its
own, made on the first run and kept in `~/.chatty/relay/` (the private key
file is readable only by you; `--dir` puts it in another directory of its
own). On Windows, the first time, Windows asks whether Python may accept
connections: allow it, or friends cannot reach the relay. Friends' Chatty
remembers its SHA-256 fingerprint from the invite code. `--name` must be
the address your friends connect to: logins are signed for that name, so a
signature made for one relay is useless on any other. Other options:

- `--port N` (default 7878, or your relay's), `--host ADDRESS` to listen on (default all).
- Without `--name`: your relay on this computer, set up by `chatty host`
  (or setup), or set up then. Needs your identity and the relay's own
  certificate (not `--members`, `--open`, `--no-tls` or `--tls-cert`).
- `--members members.json`: admit exactly the people in
  `{"alice": "<public key>", ...}` instead of your contacts. Needs no
  identity on the relay machine.
- `--open`: admit anyone. Never the default.
- `--tls-cert relay.crt --tls-key relay.key`: a certificate from a
  certificate authority (e.g. Let's Encrypt). Friends then set the relay
  without `--fingerprint`, and their system's authorities check it.
- `--no-tls`: plain TCP; friends connect with `chatty chat HOST --no-tls`.

If the relay's certificate is ever replaced (say `~/.chatty/relay/` was
lost), every friend's Chatty refuses it until they set the new fingerprint
with the `chatty relay ...` line that `serve` prints, or add a fresh invite.

## An always-on relay

A relay helps only while it runs. To make a computer that is usually on
(an old laptop, a desktop at home) the relay for good, run once, on it:

```sh
chatty-relay install
```

It asks for your passphrase, sets the relay up as `chatty host` does, and
has the system start it **whenever the computer starts, before anyone logs
in**; it is started again if it ever stops. While it runs it **keeps the
computer from going to sleep** (the screen still turns off): a sleeping
computer runs nothing, its network is off, and friends could not chat. Leave
it plugged in and on; a laptop may still sleep when its lid is closed. Every
hour it asks the router again to forward the port and checks your public
address; if that changed, the relay continues under the new one and
`chatty-relay logs` shows the `chatty relay ...` line friends need.

| Command | Does |
|---|---|
| `chatty-relay status` | whether it is set up and running, and what it did last |
| `chatty-relay logs` | what it did (`~/.chatty/service/relay.log`) |
| `chatty-relay uninstall` | stop starting it at boot (your identity and the relay's certificate stay) |

Starting before anyone logs in needs administrator rights once, at install:
Windows asks (a Task Scheduler task that runs as you, and a firewall rule
for the relay's port), and so does macOS (a LaunchDaemon that runs as you,
`sudo`). Linux needs none: a systemd user service, started at boot by
`loginctl enable-linger`. Chat on the same computer as usual, with `chatty`.

Nobody is there to type your passphrase at boot, so the always-on relay never
unlocks your private key: it checks your signed contact list with your
*public* key, recorded at install. Adding or removing a friend with `chatty
add` or `chatty remove-contact` takes effect at their next login, as with
`chatty serve`.

## Install, in detail

Both installers put Chatty in a Python environment of its own, install its
dependencies from the hash-pinned `requirements.lock` (pip refuses any
package whose contents differ from the pinned release: a tampered mirror,
a hijacked download), build Chatty with the pinned `setuptools`, and make
the `chatty` command. Run them again to upgrade. Nothing outside your home
folder is touched, and no administrator rights are needed.

| | Windows (`install.bat`) | Linux and macOS (`install.sh`) |
|---|---|---|
| Python | `py -3`, else `python` (or `%PYTHON%`) | `python3` (or `$PYTHON`) |
| environment | `%LOCALAPPDATA%\chatty\venv` | `~/.local/share/chatty/venv` |
| `chatty` command | copied into `%LOCALAPPDATA%\chatty\bin`, which is added to your own PATH | linked into `~/.local/bin` |
| uninstall | delete `%LOCALAPPDATA%\chatty`, and that folder from your PATH (Settings, "Edit environment variables for your account") | delete `~/.local/share/chatty` and `~/.local/bin/chatty` |

`install.bat` runs `install.ps1` (Windows does not run PowerShell scripts
by default; it allows this one for that run) and keeps its window open at
the end; `install.bat /quiet` does not wait, for scripts. Your identity and
contacts stay in `~/.chatty` (`%USERPROFILE%\.chatty` on Windows) when you
uninstall.

Chatty needs three packages: [`cryptography`](https://cryptography.io);
for the chat screen, [`prompt_toolkit`](https://python-prompt-toolkit.readthedocs.io)
(with its one dependency, `wcwidth`); and, for rollback protection (see
[How it works](#how-it-works)), [`keyring`](https://pypi.org/project/keyring/),
which uses your OS keyring: the Windows Credential Locker, the macOS
Keychain, or on Linux GNOME Keyring or KWallet. Windows and macOS always
have one. A Linux computer without one (a server, say) works just the
same, without rollback protection: Chatty says so at setup, when a chat or
relay starts, and by `chatty invite`, `whoami`, `contacts` and
`remove-contact`. By hand, that is:

```sh
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps --no-build-isolation .
.venv/bin/chatty --help
```

(On Windows: `py -3 -m venv .venv`, then `.venv\Scripts\pip` and
`.venv\Scripts\chatty`.)

`requirements.lock` holds one list for every platform and Python 3.10 and
newer, each platform's extra packages marked as such (for example
`pywin32-ctypes`, which `keyring` needs on Windows). The pinned
`cryptography` comes ready-made for 64-bit Windows, Apple silicon Macs and
Linux. To update the pins, review the new versions, then regenerate it
with [uv](https://docs.astral.sh/uv/):

```sh
echo "setuptools>=61" | uv pip compile --universal --python-version 3.10 --generate-hashes pyproject.toml - -o requirements.lock
```

### Your files

On Linux and macOS, `~/.chatty` and the folder received files go to are
readable only by you (mode 0700), and so is each file in them (0600).
Windows has no such modes: there a file is as private as the folder it is
in, and your user folder (`C:\Users\you`, where `.chatty` and `Downloads`
are) is open only to you, Windows itself and the computer's
administrators. So on Windows keep Chatty's folders in your user folder:
`--home`, `CHATTY_HOME` or `serve --dir` somewhere else, say `D:\`, may
be readable by everyone who uses the computer.

## How it works

1. **Identity.** Everyone has an Ed25519 signing key pair. The private key is
   sealed with ChaCha20-Poly1305 under a key derived from your passphrase with
   **scrypt**. scrypt is memory-hard, so each passphrase guess costs an
   attacker about 128 MiB of RAM.
2. **Handshake.** For each conversation, both sides make a fresh *ephemeral*
   X25519 key and **sign** it with their identity key. You check the
   signature against the key you verified in step 4 of the quick start. A
   man-in-the-middle cannot produce that signature. The answer also signs
   the ephemeral key it answers, so a late or replayed answer to an earlier
   request cannot complete a newer one.
3. **Session keys.** X25519 gives both sides the same shared secret, and
   HKDF-SHA256 turns it into one key per direction. The ephemeral keys are
   thrown away afterwards (**forward secrecy**): stealing your identity key
   later does not unlock old conversations. A session in use is **re-keyed**
   with a fresh handshake after 100 messages or 10 minutes, so someone who
   copied the session keys (say, from a memory dump) can read along only
   until then (**post-compromise security**). If your friend does not answer
   a re-key within a minute, you are warned and the next message tries
   again. Messages already on their way are not lost: when your friend
   started the re-key (or you both did at once), the old session still
   *receives* until the first
   message in the new one arrives, or for 30 seconds (so stolen old keys
   could still forge a message in that window), but is never used to send
   again. When you started it, your friend switched before answering, so the
   old session is dropped at once.
4. **Messages.** Each message gets its own key from a one-way **hash
   ratchet** and is encrypted with ChaCha20-Poly1305. Before encryption it is
   **padded** to one of a few fixed sizes (256 bytes for anything short, up to
   32 KiB), so the relay cannot tell a quick "ok" from a long story by its
   length. The authentication tag covers the sender, recipient and a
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
   users. The connection uses TLS. A relay's own self-signed certificate is
   **pinned** like an SSH host key: your Chatty knows its SHA-256
   fingerprint (from an invite code or `chatty relay`) and compares it right
   after the TLS handshake, before sending a single byte, so a machine that
   takes over the relay's address never even sees your login. By default
   the relay admits only its operator and the operator's verified contacts,
   read from the operator's signed contact list at every login: a friend
   added with `chatty add` can log in at once, and a removed one is refused
   at their next login (a connection already open stays until it ends).
   While that list cannot be trusted (edited, rolled back), the relay
   admits nobody and logs why; it keeps running, so fixing the list brings
   it back. Once started, the relay forgets the operator's private key: it
   only needs the public key to check the list.
8. **Files** travel inside ordinary messages, in parts of 20 KiB, so they
   are encrypted, padded, acknowledged and re-keyed like everything else.
   The last part carries the SHA-256 of the whole file. Only files from
   verified contacts are accepted, at most 3 at once from each, none larger
   than 25 MB (or `--max-file-size`), and none that would leave less than
   1 GB free on your disk. The parts must add up to the size the
   first one announced and arrive in order; they are written to a private
   temporary file, not kept in memory, and the file only gets its name
   once the checksum matches. The name your friend's Chatty sent is reduced
   to a plain file name: no folders (`../`), no leading dot (hidden
   files), no control or invisible characters (which could hide the real
   extension), not too long. An unfinished file is deleted after a minute
   without a new part, when its sender goes offline or is removed from
   your contacts, and when you leave the chat. At most 6 parts a second
   are sent (to all recipients together), so a big file never runs into the
   relay's rate limit and your messages keep flowing.
9. **Invite codes** are `chatty1.` plus, in base64, your username, public
   key and relay (name, port, certificate fingerprint), with a 4-byte
   checksum so a mistyped or truncated code is refused. They are public,
   like a public key, and grant nothing: what makes the key trustworthy is
   the safety number you compare. The relay part is not covered by the
   safety number, so Chatty shows it, saves it only if you have no relay
   yet, and asks before replacing the one you have (`--yes` never does).
10. **Your contact list** (`store.json`) is signed with your identity key.
   Anyone who edits it without your passphrase, for example to swap a
   friend's key for their own, is detected. The signature is only checked
   against your *decrypted* identity, so every command that reads or changes
   the store (`whoami` and `contacts` included) asks for your passphrase.
   A running chat re-reads the list for every message and command: after
   `chatty remove-contact` in another terminal, nothing more is sent to or
   accepted from that key, and a list tampered with mid-chat counts as empty.
   Your relay (address and pinned certificate) is kept in the same signed
   file, so it gets the same protection: nobody can point your Chatty at
   another relay by editing a file.
   Every save also increments a **version** inside the signed file, and the
   newest version and file hash are remembered in your **OS keyring**
   (where there is one, see [Install, in detail](#install-in-detail)). A signed but older copy of `store.json`, or a
   different copy with the same version, is refused: it could bring back a
   contact you removed. If you restored a backup on purpose, run
   `chatty reanchor` (it asks you to confirm, and for your passphrase).
   A running chat checks the keyring at every re-read too (a copy put back
   mid-chat is caught at once), so if your keyring locks, the chat counts
   the list as empty, or waits for the keyring's unlock prompt, until you
   unlock it.

All cryptography comes from the audited
[`cryptography`](https://cryptography.io) library. Nothing is hand-rolled.

## Threat model

**Chatty protects against:**

- anyone reading messages in transit, **including the relay operator**;
- modified, forged, redirected or replayed messages;
- man-in-the-middle key substitution, *if you verified safety numbers*;
- strangers using your relay (only you and your contacts, or `--members`,
  may log in), or logging in as you, even a malicious relay that forwards
  your login to another relay;
- someone who takes over your relay's address (DNS, network): with a pinned
  certificate your Chatty refuses to talk to it at all;
- oversized or malformed data. Frames are capped at 64 KiB before any memory
  is allocated, every field is strictly validated, and control characters
  (terminal escape injection) are refused; colours on your screen come only
  from Chatty, never from what a friend writes;
- files that try to escape their folder, hide, replace your files, fill
  your memory, or arrive damaged or changed (see "Files" above);
- flooding and resource exhaustion. There are per-connection rate limits, a
  per-IP and global connection cap, login and idle timeouts, and a slow client
  cannot stall the relay or fill its memory (at most 1 MiB is queued for
  each client);
- a relay that deletes messages in the middle of a conversation (you get a
  warning, even if it also forces a re-key), or holds back the last ones
  (your messages stay "not confirmed delivered");
- someone who can write your files but does not know your passphrase and
  tries to swap a friend's key or replace your whole contact list (the store
  refuses to unlock, and `whoami` never shows a key that is not yours), or,
  with an OS keyring, puts back an older copy of it;
- a stolen laptop, as long as your passphrase is strong.

**Chatty does not protect against:**

- **An always-on relay before you log in.** Your OS keyring, where the
  rollback check lives, stays locked until you log in (on macOS, a
  LaunchDaemon may never read it). Until then the always-on relay checks
  only the signature of your contact list: an older copy of `store.json` put
  back would be accepted, letting a friend you removed log in again. And
  someone who can change your files can replace both the contact list and
  the public key recorded in `~/.chatty/service/service.json`.
- **Your home address.** A relay on your computer is reached at your
  public IP address, so everyone with your invite code learns it (roughly
  where you are, and your internet provider). The port it opens on your
  router lets anyone on the internet knock; only your contacts can log in.
- **Metadata.** The relay knows who talks to whom, when, and how many
  messages. Padding hides a message's exact length, but not its size bucket.
  TLS (on by default) hides this from the network, but not from the relay
  itself. A file shows as a run of full-size messages, so the relay sees
  that a large transfer happens and roughly how large it is (to within
  20 KiB), though not the file's name, type or content.
- **What a friend sends you.** Chatty checks that a file comes from your
  friend and arrived exactly as sent, not that it is harmless: a friend
  whose computer is infected can send you malware. Chatty never opens it;
  think before you do.
- **A compromised device.** Malware running as you can log your keystrokes
  (including your passphrase), read keys from memory, read the screen, or
  replace Chatty's own code. No application can defend against that. Keep
  your OS updated, use full-disk encryption, and only install Chatty from a
  source you trust. The hash-pinned `requirements.lock` stops a package from
  being swapped on the way to you, but not a malicious release that was
  pinned on purpose. Nothing can stop a friend from taking a screenshot.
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
- **An open relay.** With `--open`, anyone can claim a free username on
  the relay. They still cannot read your messages, because you pinned your
  friends' keys, but they can cause "not online" errors.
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
  your signed `store.json` could put it back, for example to restore a
  contact you removed. The keyring stops restored backups, sync conflicts
  and old disk images, but malware running as you can usually rewrite the
  keyring as well, and moving `~/.chatty` to another path starts over. Keep
  `~/.chatty` out of shared or synced folders.
- **Secrets in memory.** Python cannot reliably wipe keys from memory.
  Before asking for your passphrase (and a relay, before making or loading
  its TLS key), Chatty turns off core dumps and, on Linux, marks itself non-dumpable (like `ssh-agent`), so a crash does not
  write keys to disk and other programs running as you cannot attach a
  debugger or read its memory. This is best effort and does nothing against
  root, or malware that replaces Chatty or logs your keystrokes. Windows
  offers neither: there other programs running as you can read Chatty's
  memory, and a crash writes a memory dump only where crash dumps were
  turned on (Windows Error Reporting's LocalDumps).

## Development

```sh
.venv/bin/pip install -e ".[test]"
.venv/bin/pytest
```

(On Windows: `.venv\Scripts\pip install -e ".[test]"`, then `.venv\Scripts\pytest`.)

GitHub Actions runs the tests on Linux, Windows and macOS, and installs
Chatty with `install.bat` and `install.sh` (`.github/workflows/tests.yml`).
`tests/test_end_to_end.py` runs the quick start with the real `chatty`
command in separate processes. The test suite runs the installers without
installing packages; try a real install into a throwaway home with
`HOME=$(mktemp -d) sh install.sh`. A few tests need one platform: they say
so when skipped (`pytest -rs`).

| Module               | Responsibility                                                       |
|----------------------|----------------------------------------------------------------------|
| `chatty/crypto.py`   | identities, signed handshake, ratcheting encrypted sessions, key file |
| `chatty/protocol.py` | strict message types (`Record` / `Message` / `Routed`) and framing    |
| `chatty/keystore.py` | identity, pinned contacts, groups and relay on disk (signed)          |
| `chatty/server.py`   | the relay: login, routing, rate and resource limits                   |
| `chatty/chats.py`    | `Conversation` → `DirectChat` / `GroupChat`, and the encrypted body    |
| `chatty/files.py`    | file sharing: file parts, safe file names, the inbox that saves files |
| `chatty/client.py`   | login (with certificate pinning), sessions on demand, outbox, re-keying, delivery accounting |
| `chatty/invite.py`   | invite codes: encoding, strict parsing                                |
| `chatty/tls.py`      | the relay's self-signed certificate and its fingerprint               |
| `chatty/cli.py`      | commands, guided setup, relay allowlist and the interactive `ChatShell` |
| `chatty/screen.py`   | the chat screen: styled lines, prompt and colours (prompt_toolkit), or plain lines |
| `chatty/hardening.py`| no core dumps, not ptrace-able (best effort; Linux and macOS)         |
