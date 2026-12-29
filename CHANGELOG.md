# Changelog

What each version of Chatty brought, newest first.

## 0.8.1

### Fixed

- Setting up Chatty in its own window on Windows could not make your address on Tor ("Tor stopped (exit code: 0xc0000142)"). Getting Tor and installing Chatty from that window could fail in the same way.

## 0.8.0

You and your friends need to upgrade together: this version can't chat with 0.7.

### New

- Chatty opens in its own window on Windows, with chat bubbles and buttons instead of commands. `chatty --terminal` still chats in the terminal.
- Chatty Guard is one button, on the first page and in Settings.
- One yes turns every protection on in the terminal too, and a line says when something is missing.

### Safer

- The window asks before each file is sent.
- Locking wipes keys and messages from memory. Friends can still reach you while Chatty is locked.
- Chatty runs as separate parts, and the one that talks to the internet never has your keys.
- Chatty is closed to your other programs from the moment it starts.
- What friends write can't pass for somebody else's message.
- Passphrases are read by a small library of Chatty's own, which wipes them after use.

### Changed

- Other profiles are kept in a folder beside the first one. Chatty moves them by itself.
- Chatty is no longer open source. From this version on, all rights are reserved, and using it needs permission.

## 0.7.0 (23 December 2026)

You and your friends had to upgrade together, and swap new invite codes once.

- Encryption that also holds against quantum computers.
- Signed invite codes: one that was changed on the way is refused.
- Profiles, each with its own key, contacts and address.
- Appearing offline.
- Erasing Chatty and its keys, also with a panic key.

## 0.6.0 (23 December 2026)

- Your key can be tied to your computer, with a recovery code on paper.
- Chats are covered while you are in another window, lock after 10 minutes, and are forgotten an hour after you read them.
- Easy passphrases are refused, and setup suggests a random name.
- Real spy tools are told apart from programs that only share a name.
- Everything goes through Tor, except the first download of Tor itself.

## 0.5.0 (23 December 2026)

- No more relays: friends always connect directly, over Tor.
- Protection against spy tools is on by default.
- Photos are cleaned of place, date and camera before they are sent.
- Bridges, for where Tor is blocked.

## 0.4.2 (22 December 2026)

- `chatty guard lock` keeps malware from replacing Chatty's program.

## 0.4.1 (22 December 2026)

- Chatty starts on every Windows computer, without extra downloads from Microsoft.
- Newer encryption libraries, and fewer libraries overall.

## 0.4.0 (22 December 2026)

- Friends can connect directly over Tor, without a relay.
- A new look and a simpler first start.
- Smooth motion, and the mouse works.
- Keys are better protected in memory.
- 35 fixes after an audit of the code.
- Big files get through slow connections.

## 0.3.0 (18 December 2026)

- Files are about 100 times faster, and can be up to 1 GB.
- Install with one command.
- Other programs are kept from reading Chatty's memory.
- macOS is no longer supported.

## Before that (September to December 2026)

- Chatty was written anew in Rust.
- A full-screen app, and a menu instead of commands.
- The first version: encrypted chat between friends, with files.
