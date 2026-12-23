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
friends' are violet, and in a chat the two are linked.

> **No outside review yet.** The cryptography comes from well-known,
> audited Rust libraries, but nobody outside the project has checked how
> Chatty puts them together. It's fine for chatting with friends. Don't
> use it where a bug could put someone in danger.

Chatty runs on **Linux and Windows**. macOS is no longer supported, though you
can still [build Chatty there](docs/installing.md#building-from-source).

## Install

Linux:

```sh
curl -fsSL https://github.com/Symantas/chatty/releases/latest/download/install.sh | sh
```

Windows, in PowerShell:

```powershell
irm https://github.com/Symantas/chatty/releases/latest/download/install.ps1 | iex
```

The installer downloads the release for your computer, checks its SHA-256,
puts `chatty` on your PATH and starts it. Run it again to upgrade.

[Installing Chatty](docs/installing.md) has the other ways: without piping a
script into your shell, or from source. It also says where Chatty keeps its
files, and how to remove it.

## Getting started

Open Chatty. First it offers to protect its own program: press Enter, and your
system asks for your computer's password. Then it asks for everything else it
needs, on five pages:

1. **What Chatty may do.** Two switches: put Chatty in your Start menu (on
   Linux, with your other programs), and watch for programs and devices
   made to read other programs' memory. If it finds one, it wipes its keys
   and closes. What it sees never leaves your computer.
2. **Your name and passphrase.** Chatty suggests a random name, so that friends
   needn't see your real one. The passphrase locks your keys, and nobody can
   recover it for you. Chatty refuses one that is easy to guess, and can make
   one for you. It then gets Tor, if you have none.
   You also get a recovery code to write down: [a new
   computer](docs/installing.md#your-key-and-your-computer) needs it.
3. **Swap codes.** Copy your code and send it to your friend, any way you
   like. It isn't secret. Paste theirs. Only once both of you have added the
   other can you find each other.
4. **Compare numbers**, on a call or in person. Your friend reads the number
   on their screen, and you say whether yours shows the same; then the other
   way round.
5. **Chat.** You can write to each other whenever both of you have Chatty
   open. The first time, it can take a few minutes until you see each other,
   because Tor has to connect.

**Don't skip step 4.** It's what protects you: if someone swapped a key on
the way, the numbers won't match, and you should answer no.

From then on, open Chatty and type your passphrase. To add another friend,
press F1 and pick "Copy my invite code", or "Add a friend" for theirs.

## Chatting

Pick a chat on the left with the arrow keys or the mouse, type, and press
Enter. **Enter on an empty line** opens a menu with everything Chatty can do.

To send a JPEG, PNG or WebP photo, type `/send ` and drop it onto the terminal.
Chatty removes its hidden details, such as where it was taken. It sends other
kinds of files only with `/send!`, because it can't clean them. Files from
friends are saved to `Downloads/chatty/<friend>/`, and Chatty never opens them.

Chatty keeps no history: messages exist only in its window, and are gone when
you quit. It covers your chats while you are in another window, and locks after
10 minutes, or at once with Ctrl-L.

All keys, commands and settings are in [Using Chatty](docs/using-chatty.md).

## No servers

You and your friends connect straight to each other, over Tor. Nobody in
between sees who you write to, and nobody learns your IP address. That also
works where Tor is blocked, [with a bridge](docs/connecting.md#where-tor-is-blocked-bridges).

Chatty had relays before 0.5. If you used one,
[everyone swaps new codes once](docs/connecting.md#if-you-used-a-relay-before);
the same goes for [anyone who used 0.6 or older](docs/connecting.md#coming-from-06-or-older).

## How it works

Your Chatty and your friend's agree on fresh keys in a handshake, signed with
the keys you compared in step 4. Every message then gets a key of its own, and
is padded so that its length says little. After 100 messages or 10 minutes
they agree on new keys, so stolen ones stop working soon. In a group,
each member gets their own encrypted copy.

Nothing is hand-rolled: the cryptography comes from
[RustCrypto](https://github.com/RustCrypto) and
[dalek](https://github.com/dalek-cryptography), and TLS from
[rustls](https://github.com/rustls/rustls). Chatty is written in Rust, with
`unsafe` code only in small, commented blocks.

[How Chatty works](docs/how-it-works.md) has the protocol step by step.

## Threat model

The full list, with the reasoning behind each item, is in
[How Chatty works](docs/how-it-works.md#threat-model).

**Chatty protects you from:**

- anyone reading your messages in transit, or seeing who you write to;
- forged, changed, replayed or redirected messages;
- someone swapping a friend's key, as long as you compared safety numbers;
- strangers: only your contacts can connect to you;
- malformed data, malicious file names and floods from strangers;
- messages that get lost on the way (you get a warning);
- someone with access to your files but not your passphrase, including a
  stolen laptop, as long as your passphrase is strong.

**It doesn't protect you from:**

- **Malware on your computer.** It can log your passphrase as you type it,
  read your screen, or replace Chatty. No app can fully stop that, though
  Chatty [makes it harder](docs/memory-protection.md).
- **What your friends send you.** Chatty proves a file came from your
  friend unchanged, not that it's safe.
- **What your files say about you.** Chatty cleans only JPEG, PNG and WebP
  photos, and what a photo shows stays.
- **Skipping verification.** If you don't compare safety numbers, you're
  trusting whoever handed you the key.
- **Being seen to use Tor.** Your network can see that, though not who you
  chat with.
- **Someone with your invite code knowing roughly when you're online.** They
  can't connect to you unless you add them, but they can see that your address
  [is in use](docs/connecting.md#what-others-can-still-see).
- **Someone who watches both ends.** They could match the times at which you
  and your friend send and receive.

## Documentation

All pages are in [docs/](https://github.com/Symantas/chatty/tree/main/docs):

| | |
|---|---|
| [Installing](docs/installing.md) | options, building from source, file locations, uninstalling |
| [Using Chatty](docs/using-chatty.md) | keys, commands, files, settings |
| [Connecting to your friends](docs/connecting.md) | over Tor, bridges, coming from a relay |
| [How Chatty works](docs/how-it-works.md) | the protocol and the full threat model |
| [How Chatty protects its memory](docs/memory-protection.md) | guarded keys, the watchdog, the kernel guard |
| [Working on Chatty](docs/development.md) | tests, releases, what is in each file |
| [Archive](docs/archive/README.md) | reports and research from when Chatty was built |

## Security

Found a vulnerability? Please report it privately, as described in
[SECURITY.md](SECURITY.md), not in a public issue.

## License

[All rights reserved](LICENSE). From version 0.4.1 on, every download has the
notices of the packages Chatty is built from, in `THIRD-PARTY-NOTICES.txt`.
