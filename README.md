# Chatty

[![Tests](https://github.com/Symantas/chatty/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Symantas/chatty/actions/workflows/tests.yml)
[![Latest release](https://img.shields.io/github/v/release/Symantas/chatty)](https://github.com/Symantas/chatty/releases/latest)
[![License: all rights reserved](https://img.shields.io/badge/license-all_rights_reserved-lightgrey)](LICENSE)

Private chat for you and your friends, on Windows and Linux. No account, no phone number, no company in between.

![Chatty's window on Windows: the chats on the left, and the one with bob as bubbles](docs/window.png)

## Highlights

- **Only you and your friends can read it.** Everything is encrypted on your computer and decrypted on theirs.
- **No servers.** You connect straight to each other through [Tor](https://www.torproject.org), so nobody in between sees who you write to, and nobody learns your IP address.
- **Friends, groups and files.** Send files of up to 1 GB. Where a photo was taken is removed before it goes.
- **No history.** Messages are gone when you quit, and Chatty locks when you are away.
- **Works where Tor is blocked,** [with a bridge](docs/connecting.md#where-tor-is-blocked-bridges).
- **Ready for quantum computers.** Chats that someone records today stay closed to them too.
- **Chatty Guard.** One button adds more protection against spy tools and malware.
- **Written in Rust,** with all of its code here to read.

## What's new in 0.8

- **A window of its own on Windows,** with chat bubbles and buttons instead of commands. Linux still chats in the terminal.
- **Chatty Guard is one button,** on the first page and in Settings.
- **You say yes to each file** before it is sent from the window.
- **Locking wipes** your keys and messages from memory, not only from the screen.
- **Chatty is split into parts,** so that the one that talks to the internet never has your keys.

The [changelog](CHANGELOG.md) says what every version brought.

## Install

**Windows,** in PowerShell:

```powershell
irm https://github.com/Symantas/chatty/releases/latest/download/install.ps1 | iex
```

**Linux:**

```sh
curl -fsSL https://github.com/Symantas/chatty/releases/latest/download/install.sh | sh
```

Run the same line again to upgrade. There are [other ways to install](docs/installing.md), also without
a script or from source.

## Getting started

Open Chatty and follow its pages:

1. **Pick a name and a passphrase.** Write down the recovery code that you get. Nobody can recover them for you.
2. **Swap codes with your friend.** Send them yours, any way you like, and paste theirs.
3. **Compare numbers** on a call or in person. If they don't match, someone is in the middle: say that they are different.
4. **Chat,** whenever both of you have Chatty open. The first time, it can take a few minutes to connect.

> [!IMPORTANT]
> Don't skip step 3. It is how you know that you are talking to your friend, and nobody else.

[Using Chatty](docs/using-chatty.md) has all buttons, keys, commands and settings.

## What it can't protect you from

- **Malware on your computer.** Chatty [makes it harder](docs/memory-protection.md), but no app can fully stop it.
- **Files from friends.** Chatty never opens them. Be as careful as with any other file.
- **Being seen to use Tor.** Your network can see that, though not who you chat with.

The [threat model](docs/how-it-works.md#threat-model) has the full list.

## Documentation

| | |
|---|---|
| [Installing](docs/installing.md) | options, where files are, removing Chatty |
| [Using Chatty](docs/using-chatty.md) | buttons, keys, files, settings |
| [Connecting to friends](docs/connecting.md) | Tor, bridges, coming from an older version |
| [How Chatty works](docs/how-it-works.md) | the encryption, step by step |
| [How Chatty protects its memory](docs/memory-protection.md) | what Chatty Guard and the rest do |
| [Working on Chatty](docs/development.md) | building, tests, what is in each file |

Found a security problem? Please [report it privately](SECURITY.md).

## License

Copyright © 2026 Symantas. All rights reserved. You may read the code here, but you need [my permission](https://github.com/Symantas) to use Chatty or any part of it. The [license](LICENSE) says it in full. The library [secret-input](secret-input/README.md) in it has [its own](secret-input/LICENSE): it is free for noncommercial use.
