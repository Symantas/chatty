# How Chatty works

The full technical detail behind the [README](../README.md): the protocol
step by step, and the complete threat model. The README has the short
version.

## The protocol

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
   Someone in relay-free mode sends a `chatty2.` code instead: the same,
   but with their **inbox** (always a `.onion` address and its certificate's
   fingerprint) where the relay was, and a checksum of its own, so no code
   reads as both versions. It is a new version on purpose: a Chatty from
   before relay-free mode refuses it, instead of taking the inbox for a
   relay to share. Chatty saves the inbox with that contact (never as your
   relay), and asks before replacing a different one; removing the contact
   forgets it. A code from a later version (`chatty3.` and on) is refused
   with a note to update Chatty.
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
   another relay by editing a file. So are your contacts' inboxes and your
   own (relay-free mode): the mode cannot be switched off, nor an inbox
   swapped, by editing the file. A Chatty that does not know these fields
   refuses the file rather than ignore them.
   Every save also increments a **version** inside the signed file, and the
   newest version and file hash are remembered in your **OS keyring**
   (where there is one, see [Install details](../README.md#install-details)). A signed but older copy of `store.json`, or a
   different copy with the same version, is refused: it could bring back a
   contact you removed. If you restored a backup on purpose, run
   `chatty reanchor` (it asks you to confirm, and for your passphrase).
   If the copy is exactly one change behind, the likely cause is a power
   cut that lost your last change: Chatty says so (reanchor, then redo
   it); saves now also flush the folder (Unix) or move write-through
   (Windows), which makes that rare. A running chat checks the keyring
   whenever the file changes and at least once a second (a copy put back
   mid-chat is caught at once), and remembers the newest copy it has seen
   even without a keyring. If the keyring locks itself meanwhile, the chat goes
   on with the contacts it has (you are told), and asks again every
   30 seconds or when the file changes. Only one Chatty changes the store at a time
   (`store.lock`); a change is refused if that lock cannot be taken.

11. **Tor** (optional, `chatty tor on`). For this it uses
   the Tor running on your computer, through its SOCKS5 port. Every
   connection to a relay then goes through Tor, except to a relay on this
   computer (which learns nothing from it), and never directly: if Tor
   does not answer, Chatty does not connect. The relay's name goes to Tor
   as a name (SOCKS5 "domain"), so it is never looked up on your network
   (no DNS query to leak which relay you use). Each connection logs in to
   Tor with a fresh random username and password, which Tor keeps on a
   circuit of its own (`IsolateSOCKSAuth`, its default). TLS and the pinned
   certificate work as before, inside Tor. The setting lives in the signed
   `store.json`, like the relay: removing it breaks the signature, and a
   Chatty that predates it refuses the file rather than connect without
   Tor. A relay named `….onion` (a Tor onion service, version 3) is only
   ever reached through Tor: without Tor on, Chatty refuses to connect
   rather than look the name up.
   **Onion relays** (`chatty host --onion`, `chatty serve --onion`). The
   relay then has no IP address at all: Chatty starts a Tor of its own
   (its own settings and data, never the system's `torrc`; no
   administrator rights), whose onion service sends each connection to the
   relay on this computer. The relay listens on 127.0.0.1 only, and nothing
   is opened on the router. The service's keys stay in
   `~/.chatty/relay/onion/`, so the address does too; the relay refuses to
   start if they no longer give the address in your invite. That Tor stops
   with Chatty, and by itself if Chatty is killed (it watches Chatty's
   process). Flood limits: every connection from Tor comes from 127.0.0.1,
   so counting them per network would let one stranger use up everyone's
   share. Tor instead starts each connection with a PROXY header naming its
   circuit (`HiddenServiceExportCircuitID haproxy`), and the relay counts
   its limits per circuit, on a port of its own that refuses any connection
   without that header. Tor itself closes a circuit that opens more than 16
   connections at once, and defends the service's introductions
   (`HiddenServiceEnableIntroDoSDefense`, and proof of work where the Tor
   supports it), so each new circuit costs a stranger real work, as a new
   address would.
   **Where Tor comes from.** For an onion service (this one, or relay-free
   mode's) Chatty runs `CHATTY_TOR` if set, else the `tor` on your PATH, else
   its own. It gets its own only after you agree: the Tor Project's Expert
   Bundle, over HTTPS from torproject.org, in the exact version whose
   SHA-256 is built into Chatty. Any other file is refused, whoever sent it.
   It is unpacked into Chatty's own data folder and changes nothing else on
   the system. A newer Tor comes with a newer Chatty, which replaces it.
12. **Relay-free mode** ("Connect privately" in the first run, or
   `chatty direct on`). There is no shared relay. Everyone's Chatty runs an **inbox**: a relay of their own, on
   127.0.0.1, behind an onion service of its own (keys in
   `~/.chatty/inbox/`), which carries messages only to and from its owner.
   A visitor who asks it for anyone else gets the same answer as for a name
   nobody has. When you come online, Chatty dials each contact's inbox
   through the same Tor; whoever is offline dials you when they start. A
   dial that fails is tried again for about ten minutes, because Tor needs
   time to connect and to publish a new inbox, and then no more. If two
   friends dial each other at once, the link at the inbox of the lower
   identity key is kept. On a link everything works as with a relay: login,
   handshake, ratchet, acknowledgements and files. An inbox's address is
   not covered by the safety number, but every login and handshake signs
   its name, so a forged address gets no session and no message. A contact
   whose inbox you do not know cannot be dialed, and Chatty never falls
   back to a shared relay for them: otherwise someone who strips the inbox
   from an invite could move your chat back to a relay that sees it.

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
that wipes freed memory (see [Threat model](#threat-model)).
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

- **Your home address, unless the relay is an onion service.** A relay on
  your computer is reached at your public IP address, so everyone with your
  invite code learns it (roughly where you are, and your internet
  provider). The port it opens on your router lets anyone on the internet
  knock; only your contacts can log in. `chatty host --onion` avoids both.
  An onion relay still learns everything listed under "Metadata" except
  the addresses of friends who use Tor (which they must, to reach it).
- **Your IP address, without Tor.** The relay sees the address each friend
  connects from. With `chatty tor on` it sees a Tor exit instead (see
  "Tor" above), but still your username and everything else listed under
  "Metadata".
- **Metadata, unless you chat without a relay.** The relay knows who talks
  to whom, when, and how many messages. In relay-free mode only the friend
  you write to sees that; still visible are, to anyone with your invite
  code, whether you are online, to your network, that you use Tor, and to
  someone who watches both ends, the timing. Padding hides a message's exact length, but not its size bucket.
  TLS (on by default) hides this from the network, but not from the relay
  itself. A file shows as a run of full-size messages, so the relay sees
  that a large transfer happens and roughly how large it is (to within
  252 KiB), though not the file's name, type or content.
  An honest relay does not *keep* this: its log never records who wrote to
  whom, not even with `--verbose`, and records who comes online or goes
  offline only with `--verbose`. A malicious relay can of course record
  whatever it sees.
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
  by you; see [Your files](../README.md#your-files)) in `~/.chatty/relay/`; whoever copies it can pose as the relay,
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
     refuses hook and AppInit DLLs and DLLs from network shares, and, once
     started, every DLL Microsoft did not sign (a rule Windows checks by
     itself, without contacting anyone). Its threads are closed to your other
     programs too, new ones within two seconds; on macOS it
     denies debuggers (`PT_DENY_ATTACH`). On Linux it also refuses to unlock
     while a debugger or tracer is already attached. Your identity
     key sits on a page of its own between two guard pages, locked in RAM (never
     swapped), left out of dumps and child processes, and unreadable except for
     the moment Chatty signs with it. The chain keys of your sessions and the key
     that seals `store.json` are kept the same way. On Linux 5.14 and later
     (where `memfd_secret` is enabled) those pages are also taken out of the
     kernel's own map of memory, and the computer does not hibernate while
     Chatty holds them; on Windows they are encrypted between uses
     (`CryptProtectMemory`, a key only the Windows kernel has). Copies of secrets that libraries make
     (scrypt's buffers, the input line that held your passphrase) are wiped
     too: every block of memory Chatty frees is overwritten with zeros first
     (about 5% more CPU time when sending files).
  2. **Tampering noticed.** A watchdog checks every two seconds, without any
     driver, for what follows. The two checks that look at *other* programs
     (known memory tools, and processes holding Chatty's memory open) run only
     with your permission: the first run asks, and `chatty guard watch on` or
     `off` changes it. The choice is in your signed `store.json`, so another
     program cannot switch it off there; people who set Chatty up before it
     asked keep the checks. While it is off, a file `not-watching` next to the
     store keeps them off until the passphrase is typed. Such a file made by
     someone else only puts the checks off until then.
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
     **Devices** are watched too, with a permission of its own (`chatty guard
     devices on`, kept in the signed store, off until you allow it): PCI
     devices and keyboards are listed every two seconds and compared with
     those there when the watch began. A new keyboard gets a notice. A new PCI
     device gets one where an IOMMU confines it, and stops Chatty where none
     does, since it could already read all memory; so does a board with the
     identity PCILeech boards ship with (10ee:0666), even one there from the
     start. A board that poses as another device and was there first is not
     noticed: the IOMMU is what stops that one, and `chatty guard` shows
     whether it is on.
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
     (a Chatty that is open holds on to it, so it stays on until that Chatty
     closes even if an administrator removes it, and its list of protected
     programs is frozen;
     `--boot` keeps it, with a systemd service, and only for a Chatty that only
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
