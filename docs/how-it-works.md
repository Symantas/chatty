# How Chatty works

The full technical detail behind the [README](../README.md): the protocol
step by step, and the complete threat model. The README has the short
version.

There is no shared server. Everyone's Chatty runs an **inbox**, which passes
messages on between its owner and one friend at a time. In the text below,
*the relay* is that inbox: usually your friend's, on their computer. The
protocol trusts it with nothing, as when Chatty still had shared relays
(before 0.5).

## The protocol

1. **Identity.** Everyone has an Ed25519 signing key pair. The private key is
   sealed with ChaCha20-Poly1305 under a key derived from your passphrase with
   **scrypt**. scrypt is memory-hard, so each passphrase guess costs an
   attacker about 128 MiB of RAM. A new passphrase must be hard to guess:
   zxcvbn estimates that on your computer, and Chatty refuses one that would
   take fewer than 10¹² guesses. The passphrases Chatty makes are five random
   words from a list of 2048 (55 bits).
   If your key is
   [tied to your computer](installing.md#your-key-and-your-computer), a random
   256-bit secret from the computer's keyring is mixed in as well (HKDF), so a
   copy of `identity.key` gives nothing to guess against. The file also holds
   that secret sealed under your recovery code, which has 128 random bits: the
   code stands in for the computer, never for the passphrase.
2. **Handshake.** Each conversation starts with two key exchanges at once,
   X25519 and ML-KEM-768, whose fresh *ephemeral* keys are **signed** with
   [helper keys](#the-helper-key), in three messages: the initiator's X25519 and ML-KEM keys
   (*init*); the friend's X25519 key and a secret only the initiator's ML-KEM
   key opens, with a hash of the init (*reply*); and the initiator signing the
   hashes of both (*confirm*). Chatty checks every signature, through the certificate
   that comes with it, against the key you verified by comparing safety numbers, so a man-in-the-middle cannot produce them.
   Each side starts using the new session only once the friend has signed
   *its own* fresh key: an old or delayed handshake message, replayed by a
   relay at any time (even after a restart), is answered at most, and never
   replaces a working session, nor holds up a new one. Every signature also covers the relay's name
   (as checked at login), both usernames, both identity keys and the
   protocol version, so a handshake made on one relay, or for another pair
   of names, is refused everywhere else. A late but genuine answer is
   ignored quietly; only a signature that does not verify gives the
   "Someone may be impersonating them" warning. If both of you start at
   once, the side whose identity key sorts lower stays the initiator and the
   other answers it.
3. **Session keys.** Each exchange gives both sides the same shared secret, and
   HKDF-SHA256 turns the two together, with a hash of all that was exchanged,
   both names, both identity keys and the relay's name, into one key per
   direction. Without either secret there are no keys: someone who records your
   chats today must break X25519, as a quantum computer may one day, *and*
   ML-KEM. The ephemeral keys are
   thrown away afterwards (**forward secrecy**): stealing your identity key
   later does not unlock old conversations. A session in use is **re-keyed**
   with a fresh handshake after 100 messages or 10 minutes (a routine
   re-key waits until your friend has picked up the previous one, so quick
   re-keys in a row never mistake messages in flight for lost ones), so someone who
   copied the session keys (say, from a memory dump) can read along only
   until then (**post-compromise security**). In a busy chat, messages go on
   in the old session while the new one is set up, up to 200 in all. After
   10 minutes nothing you write uses it any more: it waits for the new keys,
   so the first message after a pause already has them. If your friend does
   not answer a re-key within a minute, you are warned (and told how many
   messages wait), and the next message tries again. If you quit while
   messages wait, Chatty gives them 5 seconds, then says what was not sent.
   Messages already on their way are not lost: your friend keeps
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
   counter, so tampering, redirection and **replays** are all rejected. A jump in the counter means that
   the relay lost or withheld messages, or that your friend's Chatty skipped them, and you are warned. If the relay instead forces a
   re-key (which restarts the counter), you get a "could not decrypt ...
   may have been lost" warning, and the first message of the new session
   says how many were sent in the old one, so you are told exactly how many
   "were never delivered".
5. **Delivery confirmation.** No later message reveals that the relay
   withheld the *last* ones, so every message also acknowledges what has
   arrived so far (inside the encryption, invisible to the relay). If your
   friend has nothing to say, their Chatty sends an acknowledgement of its
   own after 2 to 8 seconds, at random (or when it quits), padded like any message. If a message you sent is
   not acknowledged within a minute, you see "N message(s) to bob not
   confirmed delivered", and Chatty re-keys the session so that the
   accounting starts afresh. If the connection ends first, you see it at
   once. That is a suspicion, not a proof: a friend
   whose computer went to sleep looks the same. Messages still waiting for
   a first handshake are reported the same way ("not sent yet"), and so are
   unconfirmed messages when your friend's Chatty restarts and cannot vouch
   for the old session.
6. **Groups** send a separately encrypted copy to each member over the
   pairwise sessions. The group name travels *inside* the encryption, and
   there is no shared group key that could leak.
   **Did everyone get the same?** Every copy of a group message (and of a file,
   its last part) carries the same random ID. Within some seconds, those who got
   it tell the other members of *their own* group of that name what they got:
   SHA-256 digests, encrypted and padded like a message. If a friend got something else
   under the same ID, you are warned, with both names: the sender or that
   friend may be lying, and Chatty can't tell which, because nothing you write is
   signed for others to see. If a friend has a message that hasn't reached you a minute
   later, though you had a session with its sender all along, you get one
   notice. Both are shown only if sender and friend are in your own group
   of that name, and seldom for the same people. A file counts as received only once it
   is saved: one that was not is never confirmed to the others. A check holds neither the ID nor the sender's
   key, so a member who was left out can't work out the text from it; they
   learn that someone wrote to the group, and who, if they know them.
7. **Inbox.** Your inbox is on your own computer, on 127.0.0.1, behind an
   onion service of its own (keys in `~/.chatty/inbox/`), and carries messages
   only to and from you. A visitor who asks it for anyone else gets the same
   answer as for a name nobody has. The
   connection uses TLS 1.3 inside Tor, with the key exchange X25519MLKEM768:
   anything older or weaker is refused, both ways. The inbox's own self-signed certificate is **pinned** like an
   SSH host key: Chatty knows its SHA-256 fingerprint from the invite code and
   compares it right after the TLS handshake, before sending a single byte.
   **Logging in** then takes four steps, each tied to this TLS connection (by a
   value that both ends derive from it, and that no other connection has):
   1. the visitor says only that they know whose inbox they want: an HMAC under
      a key made from the owner's identity key, which is in the invite code. A
      visitor who gets that wrong is turned away and learns nothing;
   2. the inbox signs, with its owner's [helper key](#the-helper-key), that it is its owner's.
      If the signature isn't that friend's, the visitor hangs up, having said nothing of who they are, and
      you are warned;
   3. the visitor gives their name and key, and signs both, with a helper key too, together with the
      owner's key, the inbox's name (the address they dialed) and fresh random
      numbers from both;
   4. the inbox lets them in, or not.

   So an inbox can't pass a login on to another, and a forged address in an
   invite doesn't learn who came.
   The inbox admits only you and your verified contacts, read from your signed
   contact list at every login: a friend you add can log in at once, and a
   removed one is refused at their next login; one already connected is
   disconnected within about 20 seconds. While that list cannot be trusted
   (edited, rolled back), the inbox admits nobody and says why.
   **Only friends can find it.** Tor's network holds a *descriptor* of each
   onion service, which says how to reach it. Yours is sealed, with Tor's own
   client authorization, for one X25519 key of each friend whose code you
   added; the public half is in their code. Your own such key belongs to this
   Chatty home alone. Its secret half is derived from your identity key and a
   random salt in `store.json`, so it is in no file. Tor takes a service without any such key for a
   public one, so there is always one more, whose secret half nobody has; and if Tor
   says that it did not take a key, Chatty ends it. Tor reads the
   keys from files as it starts: they are there for that moment only. On Linux they are never on
   the disk: Tor gets them in sealed memory, and finds links to that where the files would be.
   When contacts change, also in another terminal, Chatty starts Tor again within
   seconds. Telling it to read the keys again would not do: Tor would go on
   sealing with the same secret as before, which a friend you removed has,
   and with the same ways in. After a new start both are new. Chatty then dials
   your other friends itself, as their Tors may look for you where you were.
   Someone else with your address can still fetch the descriptor, and
   open its outer layer. In there are only a throwaway key and a list of random-looking
   entries, filled up to a multiple of 16. So they learn that it exists, and
   when a new one appears: Tor uploads one at each start and every hour or two, and
   the network keeps it for three hours
   ([what that means](connecting.md#what-others-can-still-see)).
8. **Files.** `/send` sends only photos, and cleans them first. (The window on Windows has you confirm each
   file, and sends what it can't clean only with "Send as it is".) A photo (JPEG, PNG or WebP, told
   by its content) is written anew with only the parts that make up the
   picture, taken from a list of what may stay; of its metadata, only the
   orientation is kept. Anything else is refused unless you insist
   (`/send!`). The name sent is `photo` or `file` with the extension. The file
   is opened once, so another one can't take its place. Files travel inside ordinary messages, in parts of 252 KiB, so they
   are encrypted, padded, acknowledged and re-keyed like everything else.
   The last part carries the SHA-256 of the whole file. Only files from
   verified contacts are accepted, at most 3 at once from each, over all your links to them, none larger
   than 1 GB (or `--max-file-size`), and none that would leave less than
   1 GB free on your disk. While your window is locked, at most 1 GB of each
   friend's files is written, over all your links to them, counted anew at each lock. What counts is what
   was written, not the size that a file claims: so a friend can't find out for less than 1 GB whether
   you are locked. A file beyond that is cut off, also in the middle. Whoever sends a file that is refused, for
   whatever reason, is told only that you take no more files right now. The parts must add up to the size the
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
   images, documents with macros, older Office documents, web pages and SVG pictures) get `_` appended, and names Windows acts
   on by themselves (`desktop.ini`) a `_` in front. A file is refused unless
   it fits on the disk with 1 GB to spare, counting what files already on
   their way will still take, and its space is set aside when it starts;
   each friend may send at most 500 files or 20 GB an hour, and refusals
   are told at most five a minute per friend. An unfinished file is deleted after a minute
   without a new part, when its sender goes offline or is removed from
   your contacts, and when you leave the chat. A sender keeps at most 8
   parts to each recipient on their way without confirmation, on a slow
   connection only as many as arrive within 10 seconds (at least 2), and the
   recipient confirms every other part as it arrives: so a file goes as
   fast as the slower of the two connections allows, yet never piles up in
   the relay (where a part that does not fit bounces back to its sender). At
   most 100 parts a second are sent, so a big file never runs into the
   relay's rate limit, and your messages keep flowing meanwhile.
9. **Invite codes** are `chatty3.` plus, in base64, your username, public
   key, inbox (a `.onion` address and its certificate's fingerprint) and the
   key your Tor finds friends with, all signed with your identity key. A
   changed, mistyped or truncated code is refused. They are public,
   like a public key, and grant nothing: what makes the key trustworthy is
   the safety number you compare, and through the signature that vouches for
   the rest too. Chatty saves the inbox with that contact, and asks before
   replacing a different one, as the code may be an old one of theirs
   (`--yes` never does, and `/add` in the chat keeps the old one); removing the contact
   forgets it. Codes from before 0.7 (`chatty1.` and `chatty2.`) are not signed,
   and are refused with a note on what to do. So is a code
   from a later version (`chatty4.` and on).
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
   Your contacts' inboxes and your own are kept in the same signed file, so no
   inbox can be swapped by editing it. A Chatty that does not know these fields
   refuses the file rather than ignore them.
   Every save also increments a **version** inside the signed file, and the
   newest version and file hash are remembered in your **OS keyring**
   (where there is one, see [The keyring](installing.md#the-keyring)), under
   your identity key, so also when the folder is moved. A signed but older copy of `store.json`, or a
   different copy with the same version, is refused: it could bring back a
   contact you removed. If you restored a backup on purpose, run
   `chatty reanchor` (it asks for your passphrase, then to confirm).
   It says what the backup changes, compared with `store.last`, a copy of
   the newest list that Chatty keeps beside it, or lists all it holds if
   that copy is gone too. The backup is then saved as the newest version,
   so every older copy stays refused.
   If only `identity.key` is missing, Chatty makes no new identity over
   your list: put the key back from a backup, or move the list away first.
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

11. **Tor.** Chatty starts a Tor of its own (its own settings and data, never
   the system's `torrc`; no administrator rights). It makes your inbox's onion
   service and dials your friends' inboxes, so no connection between you
   leaves Tor, and nothing is opened on the router. If Tor does not work,
   Chatty does not connect. An inbox's name goes to Tor as a name (SOCKS5
   "domain"), so it is never looked up on your network. Each connection logs
   in to Tor with a fresh random username and password, which Tor keeps on a
   circuit of its own (`IsolateSOCKSAuth`). The onion service's keys stay in
   `~/.chatty/inbox/`, so the address does too; Chatty refuses to start the
   inbox if they no longer give the address in your invite. That Tor stops
   with Chatty, and by itself if Chatty is killed (it watches Chatty's
   process). On Linux Tor and Chatty meet at two socket files in `~/.chatty/inbox/tor/`, a folder that only
   you can open, and not at ports, which every program and user of this computer could reach.
   Flood limits: every connection from Tor comes from this computer, so
   counting them per network would let one stranger use up everyone's share.
   Tor instead starts each connection with a PROXY header naming its circuit
   (`HiddenServiceExportCircuitID haproxy`), and the inbox counts its limits
   per circuit, where it refuses any connection without that header. Tor
   itself closes a circuit that opens more than 16 connections at once, and
   defends the service's introductions (`HiddenServiceEnableIntroDoSDefense`,
   and proof of work where the Tor supports it), so each new circuit costs a
   stranger real work.
   **Where Tor comes from.** Chatty runs `CHATTY_TOR` if set, else its own, else the `tor` on
   your PATH. It gets its own only after you agree: the Tor Project's Expert
   Bundle, over HTTPS from torproject.org, in the exact version whose
   SHA-256 is built into Chatty. Any other file is refused, whoever sent it.
   It is unpacked into Chatty's own data folder and changes nothing else on
   the system. A newer Tor comes with a newer Chatty, which gets it through the
   Tor that is there (its own earlier one, with all files unchanged, or the one
   on your PATH) and otherwise asks first.
   Every time before its own Tor starts, Chatty checks each of its files
   against the SHA-256 built in, and that no other file is there; if
   anything differs, it runs neither that Tor nor another in its place. Once
   its own Tor has run here, your signed contact list says so, and Chatty does
   not use the one on your PATH if its own is gone. If it does use another Tor,
   or `CHATTY_BRIDGES`, it names it. A
   Tor from elsewhere (and `CHATTY_TOR`) must be version 0.4.9.14 or newer: older ones lack
   fixes that protect you. (On Windows these checks stop a swapped or damaged Tor, not
   a program that already runs as you and changes files at the right moment.)
   On Linux Chatty copies Tor, its own libraries and lyrebird into memory, checks its own
   Tor's once more there, and runs [those copies](memory-protection.md#1-closed-to-other-programs),
   which nobody can change or read.
   **If Tor dies**, Chatty says so and starts it again, checked again, with
   the same address, at the same port or socket file.
   **Nothing outside Tor.** Chatty itself connects only to this computer: to its
   own inbox, and to Tor's SOCKS port or socket file. Any other address is refused in the code
   that connects, and names are never looked up. There are two exceptions: the first
   download of Tor, and the list of a release, which a
   [locked Chatty](installing.md#locking-the-program) gets from GitHub when you
   upgrade it. A test runs a whole chat where there is no network, and fails
   if anything tried to leave.
   **Bridges.** With [bridges](connecting.md#where-tor-is-blocked-bridges) set,
   every Tor that Chatty starts reaches the network only through them,
   disguised by lyrebird, which comes with Chatty's own Tor. On Linux Chatty starts lyrebird
   itself, and starts both again if one ends. If there is a
   mistake in them, Tor is not started without them. The bridges go to Tor through a pipe, not as arguments,
   which others on the computer could see. They are kept in the signed store.
   The first time you unlock it, Chatty takes them from `bridges.txt` in the
   inbox's own folder, in the Chatty folder around that, or in
   your usual Chatty folder (`CHATTY_HOME` or `~/.chatty`), and says so. A Chatty
   up to 0.5.0 can't open a store with bridges in it.
12. **Finding each other.** When you come online, Chatty dials each contact's
   inbox; whoever is offline dials you when they start. A dial that fails is
   tried again for about ten minutes, because Tor needs time to connect and to
   publish a new inbox, and then no more. If two friends dial each other at
   once, the link at the inbox of the lower identity key is kept. An inbox's
   address is not covered by the safety number, but every login and handshake
   signs its name, so a forged address gets no session and no message. A
   contact whose inbox you do not know cannot be dialed, only dial you. An
   inbox belongs to one person, so Chatty neither saves nor dials one that is
   your own or that another contact has already.

### The helper key

A chat has to sign each login and each handshake, for as long as it runs. Your identity key doesn't stay
in memory for that. When you type your passphrase, it signs a **certificate** for a new Ed25519 key, the helper key, and is
wiped. The helper key then signs in its place.

- **What a certificate says:** the helper key, since when it counts and until when, and whose it is. It
  counts for a day after the unlock, from the last full hour: 24 to 25 hours in all. Chatty refuses one that would count for longer
  or that names more of the time than the hour, and a login or handshake that the identity key signed itself.
- **In every signature:** what is signed holds the certificate too, so no other can be put in its
  place. Every message brings its own, so a new helper key in the middle of a handshake breaks nothing.
- **A new one at each unlock.** Friends see the certificate, so a change at once would show them when you
  unlocked. The old key goes on signing until the next full hour if it still counts, and is wiped then.
- **What it opened ends with it.** A login and a session last until the first of the two helper keys that opened them runs
  out, and 10 minutes more, also if nothing is said. Then both sides end them, by the clock and by the time that went by. For
  an open chat you notice nothing of this: in the last hour each side renews its own part with its new key. A login is signed
  again on the same connection, and a session gives way to a new one. The 10 minutes are there because a
  new key may start only as the old one ends.
- **After a day it signs nothing more.** Chatty asks for your passphrase before that, and goes offline
  without it ([what you see](using-chatty.md#once-a-day)).
- **What it can't do:** change your contacts or groups, sign an invite code or make another helper key. A running chat asks for
  your passphrase for each change of that kind.

Whoever steals your helper key, from memory, can log in and start new handshakes as you until its day is over, and stay for
10 minutes after that at most. That goes on after you lock, unlock or quit, as nothing takes a certificate back. They can't read chats that you have, nor pose
to you as your friends.

Each side looks at **its own clock** to see whether a certificate counts. It allows 10 minutes at the start, for clocks that differ a
little, and nothing at the end. If the time doesn't fit, there is no connection, and Chatty says that a clock is wrong; it
believes that only from an inbox that proved whose it is. If your clock is set back, old helper keys of your friends
count for you again, stolen ones too.

### Libraries

All cryptography comes from widely used, audited Rust libraries: the
[RustCrypto](https://github.com/RustCrypto) and
[dalek](https://github.com/dalek-cryptography) crates for the end-to-end
encryption, and [rustls](https://github.com/rustls/rustls) with
[aws-lc-rs](https://github.com/aws/aws-lc-rs) for TLS and for ML-KEM.
Nothing is hand-rolled. How the parts are put together is Chatty's own:
the login and the handshake are also [proved in a model](../formal/README.md).

**Why Rust.** Chatty 0.1 was written in Python; 0.2 is the same program
rewritten in Rust, with the same files, invite codes and protocol. Rust
rules out whole classes of bugs at compile time (buffer overflows,
use-after-free, data races between threads), and the crate forbids
`unsafe` code everywhere but in a few small, commented blocks: the system
calls that harden the process and mark received files, and the allocator
that wipes freed memory (see [How Chatty protects its
memory](memory-protection.md)).
Integer overflow is checked in release builds too, and a panic aborts
rather than leave a half-updated state behind. Secret keys, passphrases
and session keys are overwritten in memory as soon as they are dropped
([`zeroize`](https://docs.rs/zeroize)), which Python could not do, and the
encryption and hashing libraries do the same with their own keys and
states. That is best effort: HMAC and HKDF leave some of what they compute
on the way on the stack, and the compiler may leave copies there or in
registers. The JSON
the relay and your friends send is parsed strictly (no duplicate keys, no
`NaN`, bounded nesting), and every message type is checked field by field
before use.

## Threat model

**Chatty protects against:**

- anyone reading messages in transit, and anyone who records them now to
  decrypt them with a quantum computer later;
- modified, forged, redirected or replayed messages, and replayed, delayed
  or moved handshakes: an old handshake message (even one from before a
  restart, or with a leaked ephemeral key) never starts a session, and one
  made on another relay or for other usernames is refused;
- man-in-the-middle key substitution, *if you verified safety numbers*;
- strangers using your inbox (only you and your contacts may log in), or
  logging in as you, even a malicious inbox that forwards your login to
  another;
- someone who takes over a friend's address, or puts another one into an invite
  code: the certificate is pinned, every handshake is signed, and an
  inbox must prove that it is your friend's before it learns who you are;
- a stranger who found an inbox's address and wants to know whose it is;
- a friend who sends the members of a group different things, or leaves some
  out, when the others run an honest Chatty (see "Groups" above, and the known
  gaps);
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
  (128, at most 4 from one network, an IPv4 /24 or IPv6 /64), and when it is
  full one of them, picked at random, is closed to make room, so neither
  holding connections open nor opening new ones all the time keeps a friend
  out for long; each network may open 5 connections a second (10 at
  once), and a Tor circuit one every 2 seconds (3 at once);
  the TLS handshake and the login share one deadline of 5 seconds (15 through
  Tor, which is slower); and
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
- a friend who floods your Chatty with handshakes or parts of files: they are
  answered at a pace that stays under the relay's limit, so your chat goes on;
- a relay that floods your Chatty with forged messages (at most 64 wait to
  be handled, then Chatty stops reading; one warning per friend every 10
  seconds), or stops reading what you send (the connection is given up
  after 30 seconds instead of freezing Chatty). What a relay says in an
  error is shown as its unverified word;
- someone who can write your files but does not know your passphrase and
  tries to swap a friend's key or replace your whole contact list (the store
  refuses to unlock, and `invite` never shows a key that is not yours), or,
  with an OS keyring, puts back an older copy of it;
- a stolen laptop, as long as your passphrase is strong;
- a stolen copy of your Chatty folder, whatever your passphrase is, if your key
  is tied to your computer and the thief has neither its keyring nor your
  recovery code.

**Chatty does not protect against:**

- **Being seen to use Tor.** Your network sees that you do, unless you use
  bridges.
- **Showing roughly when you are online, to those who have your invite code.**
  Strangers who got it and friends you removed can't connect to you, but can see that
  your address is in use, and when that starts and, some hours late, ends
  ([more, and what to do](connecting.md#what-others-can-still-see)).
- **What your files say about you**, beyond the hidden details of a photo.
  What it shows stays, and so do traces and marks in the picture itself. Files
  sent with `/send!` or "Send as it is" go out as they are, if they can't be cleaned.
- **Metadata, against someone who watches both ends.** Only the friend you
  write to sees that you write, when and how much. Someone who can watch both
  your network and your friend's could match the timing and size of what goes
  through Tor. Padding hides a message's exact length, but not its size
  bucket, and a file shows as a run of full-size messages.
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
  (`./install.sh --source`) from a commit you checked. The jobs that build a
  release can't publish anything, so a dependency gone bad can't replace the
  files of other releases, and GitHub attests which workflow made each file
  ([how to check](installing.md#checking-a-download)). Once a week CI runs
  `cargo audit` against `Cargo.lock` for known vulnerabilities. Nothing can stop a friend from taking a screenshot.
  Re-keying only heals after a one-off theft of *session* keys, and only
  once the re-key completes: a relay can hold back the handshake, and then
  what you write waits, unsent, once the old session has reached its limit
  (you are warned after a minute). Confirmations, which say nothing you
  wrote, still use it. Someone who has your helper key can run new handshakes as you
  until its day is over (what they opened ends 10 minutes later), and someone who has your identity key can for as long as you use it.
- **A clock that is set back.** Your Chatty then takes helper keys of your friends that had run out, so
  one that was stolen counts again. Let your computer set its clock by itself, and look at it if
  Chatty says that a clock is wrong.
- **A friend who spends 1 GB to learn whether you are locked.** While you are, Chatty saves no more than that
  from each friend, and a friend whose Chatty is changed can see where it stops. You see a notice of the refused file.
- **Skipped verification.** If you add a contact without comparing the safety
  number (or with `--yes`), you are trusting whoever handed you the key.
- **Denial of service by the relay.** A malicious relay can always drop
  messages. A gap in the middle is proven, but when it holds back
  everything from some point on, you only get "not confirmed delivered"
  after a timeout: it cannot be told apart from a friend going offline
  without saying so. Acknowledgements only cover messages with nothing
  missing before them, so after a gap your messages from that point on are
  reported "not confirmed delivered" once, even those that did arrive;
  then the re-key restores confirmations.
- **Timing.** Acknowledgements are padded like messages, but their timing
  tells the relay that a message was received some seconds earlier.
- **Rolling back your contact list, without a keyring or against malware.**
  Without an OS keyring (you are warned), someone who saved an old copy of
  your signed `store.json` could put it back while Chatty is not running,
  for example to restore a contact you removed (a running Chatty remembers
  the newest copy it has seen). The keyring stops restored backups, sync conflicts
  and old disk images, but malware running as you can usually rewrite the
  keyring as well, and moving `~/.chatty` to another path starts over. Keep
  `~/.chatty` out of shared or synced folders.
- **Secrets in memory, against malware or an administrator.** Chatty wipes
  keys from memory once it no longer needs them, but while a chat runs they
  are there by necessity. It keeps your other programs out of its memory,
  gives your keys pages of their own, stops when it notices tampering, and on
  Linux can have the kernel keep root out too. That raises the cost of an
  attack and doesn't rule one out: [How Chatty protects its
  memory](memory-protection.md) says what each layer does and
  [what it can't stop](memory-protection.md#what-this-cant-stop).

## Known gaps

These gaps are known, and a change to Chatty could close or narrow them:

- **Identity keys are not quantum-safe.** They are Ed25519. Someone with a
  quantum computer could one day forge signatures, and pose as your friend from
  then on. What was written before stays secret.
- **The group check can be dodged.** It works between members who are online together and
  have a session with each other, and what waits to be told is lost when you
  quit. A sender can use a different ID for each copy: then everyone gets a
  notice that a message is missing, not a warning that two differ. They can
  also hide a message among hundreds sent in seconds, or put off the notice
  by sending the one they left out an endless file. And
  a member who lies can make an honest sender look bad, which is why the
  warning names both.
- **An old contact list put back** is noticed only by this computer's keyring
  (see "Your contact list" above). Friends could notice too, if your Chatty
  told theirs, encrypted, which version of its list is the newest.
- **Malware that gets to your identity key as you unlock Chatty can copy it.** It is in memory only for that moment,
  and when you confirm a change of your contacts. If the key
  were kept in a hardware token, such as a security key, malware could use it
  while it's plugged in, but not take it away.
