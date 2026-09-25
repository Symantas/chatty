# Chatty

End-to-end encrypted command-line chat for you and your friends.

Messages are encrypted on your computer and can only be decrypted on your
friends' computers. The relay server that passes them along sees only
scrambled bytes. It cannot read, change or forge a message without being
detected.

```
[20:14] bob: pizza at 8?
[20:15] [friends] carol: I'm in
> /msg bob see you there
```

## Install

Chatty needs Python 3.10+. Install its dependencies from the hash-pinned
lock file, so pip refuses any package whose contents differ from the pinned
release (a tampered mirror, a hijacked download):

```sh
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps --no-build-isolation .
.venv/bin/chatty --help
```

`requirements.lock` pins `cryptography`, everything it depends on, and the
`setuptools` that builds Chatty; `--no-build-isolation` makes pip use that
one instead of downloading an unpinned copy. To update the pins, review the
new versions, then regenerate the file with
[pip-tools](https://pip-tools.readthedocs.io):

```sh
pip-compile --generate-hashes --allow-unsafe --build-deps-for wheel \
    --strip-extras --no-emit-index-url -o requirements.lock pyproject.toml
```

**Rollback protection (recommended).** With the optional
[`keyring`](https://pypi.org/project/keyring/) package and a working OS
keyring (macOS Keychain, Windows Credential Locker, GNOME Keyring or
KWallet), Chatty notices when an old copy of your contact list is put back
(see [How it works](#how-it-works)). On Linux with Python 3.11, use
`requirements-keyring.lock` instead of `requirements.lock` above; it pins
`keyring` and its dependencies by hash too. Elsewhere, regenerate it with the
command above plus `--extra keyring -o requirements-keyring.lock`. Without a
keyring, every command that asks for your passphrase warns that rollback
protection is off.

## Quick start

**1. Each person creates an identity** (a key pair, locked with a passphrase):

```sh
chatty init alice
```

This prints your **public key** and **safety number**. The public key is safe
to share with anyone. Your private key never leaves `~/.chatty` and is stored
encrypted.

**2. Exchange public keys and verify them.** Send your username and public key
to each friend (chat, email, anything). Then compare **safety numbers** in
person or on a call:

```sh
chatty add-contact bob 3f9a...c21e      # asks: "Have you compared this safety number...?"
chatty whoami                           # shows your own safety number
```

> ⚠️ Comparing safety numbers is the step that protects you from a
> man-in-the-middle. If someone swapped Bob's key for their own on the way to
> you, the numbers would not match.

**3. One person runs a relay** on a machine the others can reach (a small VPS,
or a home computer with port forwarding):

```sh
chatty serve --name relay.example.org --port 7878 --members members.json
```

`--name` is the address your friends type in `chatty chat`. Logins are signed
for this name, so a signature made for one relay is useless on any other.

`members.json` lists who may use the relay:

```json
{"alice": "<alice's public key>", "bob": "<bob's public key>"}
```

**4. Chat:**

```sh
chatty chat relay.example.org
```

| In the chat              | Does                                              |
|--------------------------|---------------------------------------------------|
| `/to bob` or `/to friends` | pick a contact or group, then just type           |
| `/msg bob hi`            | one direct message                                 |
| `/group friends hi`      | one group message                                  |
| `/verify bob`            | show both safety numbers again                     |
| `/contacts`, `/help`, `/quit` |                                               |

Groups are local lists of verified contacts:
`chatty group create friends bob carol`. Each member should create the same
group on their side. A group label from someone who is not in *your* group
of that name is shown as `(unconfirmed)`.

### Optional: TLS between you and the relay

End-to-end encryption already protects message **content**. TLS also hides
the **metadata** (who is talking to whom) from people watching the network:

```sh
openssl req -x509 -newkey ed25519 -nodes -days 365 -subj "/CN=relay.example.org" \
    -addext "subjectAltName=DNS:relay.example.org" -keyout relay.key -out relay.crt
chatty serve --name relay.example.org --tls-cert relay.crt --tls-key relay.key --members members.json
chatty chat relay.example.org --tls-ca relay.crt     # trust exactly this certificate
```

## How it works

1. **Identity.** Everyone has an Ed25519 signing key pair. The private key is
   sealed with ChaCha20-Poly1305 under a key derived from your passphrase with
   **scrypt**. scrypt is memory-hard, so each passphrase guess costs an
   attacker about 128 MiB of RAM.
2. **Handshake.** For each conversation, both sides make a fresh *ephemeral*
   X25519 key and **sign** it with their identity key. You check the
   signature against the key you verified in step 2 of the quick start. A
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
   users.
8. **Your contact list** (`store.json`) is signed with your identity key.
   Anyone who edits it without your passphrase, for example to swap a
   friend's key for their own, is detected. The signature is only checked
   against your *decrypted* identity, so every command that reads or changes
   the store (`whoami` and `contacts` included) asks for your passphrase.
   A running chat re-reads the list for every message and command: after
   `chatty remove-contact` in another terminal, nothing more is sent to or
   accepted from that key, and a list tampered with mid-chat counts as empty.
   Every save also increments a **version** inside the signed file, and the
   newest version and file hash are remembered in your **OS keyring**
   (optional, see Install). A signed but older copy of `store.json`, or a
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
- strangers using your relay (with `--members`), or logging in as you, even
  a malicious relay that forwards your login to another relay;
- oversized or malformed data. Frames are capped at 64 KiB before any memory
  is allocated, every field is strictly validated, and control characters
  (terminal escape injection) are refused;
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

- **Metadata.** The relay knows who talks to whom, when, and how many
  messages. Padding hides a message's exact length, but not its size bucket.
  TLS hides this from the network, but not from the relay itself.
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
  number, you are trusting whoever handed you the key.
- **An open relay.** Without `--members`, anyone can claim a free username on
  the relay. They still cannot read your messages, because you pinned your
  friends' keys, but they can cause "not online" errors.
- **Message history.** There is none on purpose. Messages exist only in your
  terminal while Chatty runs.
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
  Before asking for your passphrase (and a relay, before loading its TLS
  key), Chatty turns off core dumps and, on Linux, marks itself non-dumpable (like `ssh-agent`), so a crash does not
  write keys to disk and other programs running as you cannot attach a
  debugger or read its memory. This is best effort and does nothing against
  root, or malware that replaces Chatty or logs your keystrokes.

## Development

```sh
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
```

| Module               | Responsibility                                                       |
|----------------------|----------------------------------------------------------------------|
| `chatty/crypto.py`   | identities, signed handshake, ratcheting encrypted sessions, key file |
| `chatty/protocol.py` | strict message types (`Record` / `Message` / `Routed`) and framing    |
| `chatty/keystore.py` | identity, pinned contacts and groups on disk                          |
| `chatty/server.py`   | the relay: login, routing, rate and resource limits                   |
| `chatty/chats.py`    | `Conversation` → `DirectChat` / `GroupChat`, and the encrypted body    |
| `chatty/client.py`   | sessions on demand, outbox, re-keying, delivery accounting            |
| `chatty/cli.py`      | commands and the interactive `ChatShell`                              |
| `chatty/hardening.py`| no core dumps, not ptrace-able (best effort)                          |
