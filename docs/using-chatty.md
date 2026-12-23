# Using Chatty

Everything you can do once Chatty runs. To install it and add your first
friend, start with the [README](../README.md).

## The window

Your chats are on the left: Home (your invite code and notices), then each
contact and group, with unread counts. In relay-free mode, `●` marks friends
who are online and `○` those who aren't.

Press **Enter on an empty line** for a menu with everything Chatty can do
(F1 opens it too). Yes-or-no questions start on "No", so pressing Enter by
accident never agrees to anything.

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

Chatty keeps no history. Messages exist only on screen and are gone when
you quit. Whatever a friend sends is shown as plain text: it can't add
colours, move the cursor or mess with your terminal.

## Commands in the chat

If you'd rather type than use the menu:

| Command | |
|---|---|
| `/to bob`, `/to friends` | switch to a contact or group |
| `/msg bob hi` | send one message without switching |
| `/send photo.jpg`, `/send bob photo.jpg` | send a photo, without its hidden details |
| `/send! report.pdf`, `/send! bob report.pdf` | send any other file, as it is |
| `/invite` | your invite code and safety number |
| `/add chatty2....` | add a friend from their invite code |
| `/accept bob` | let someone into your relay |
| `/verify bob` | show both safety numbers again |
| `/remove bob` | forget a contact |
| `/newgroup friends bob carol`, `/groupadd friends dave` | groups (each member creates the same group on their side) |
| `/contacts`, `/help`, `/quit` | |

If a contact and a group share a name, `@bob` means the contact and `[bob]`
the group, as in `/msg @bob hi`.

## Files

Send a photo with `/send photo.jpg`, or type `/send ` and drop the photo onto
the terminal. Files up to 1 GB go in the background while you keep
chatting, as fast as both connections allow (up to about 24 MB/s).

A JPEG, PNG or WebP photo (up to 100 MB) goes out without what its file says
about you: where and when it was taken, the camera, the author, small copies
and videos inside it. Your own file stays as it is. Colour profiles go too, so
some photos look a little duller. What can't be removed is what the picture
shows, and traces in the picture itself, such as those of the camera or a
hidden watermark.

Chatty can't clean other kinds of files (documents, videos, iPhone's HEIC
photos), and they can hold your name, your place or your device. `/send`
refuses them, and also a photo it can't clean because it is damaged, unusual or
too large. If you want to send one anyway, use `/send!`: it goes out as it is,
with all its hidden details. For a HEIC photo, save it as a JPEG first.

Your friend never sees the file's name on your computer: it arrives as
`photo.jpg`, or as `file.pdf` for a PDF. A document can still hold its name, or
yours, inside.

Files from friends are saved to `Downloads/chatty/<friend>/` in your home
folder (or `~/.chatty/received` if you have no Downloads folder). Chatty
never opens or runs them, and never overwrites anything: a second
`photo.jpg` becomes `photo (1).jpg`. The usual kinds of files that run
something when opened, such as programs, installers, web pages and older Office
documents, get a `_` added (`setup.exe_`, `letter.doc_`), and on Windows every file is marked as downloaded from the
internet, so Windows warns before opening it. Treat them like email
attachments.

To change the size limit, start the chat with `chatty chat
--max-file-size 4000` (in MB). Both of you need the same setting.

## Commands in the terminal

| Command | |
|---|---|
| `chatty` | chat; the first time, set Chatty up |
| `chatty invite` | show your invite code and safety number |
| `chatty add CODE` | add a friend from their invite code |
| `chatty contacts`, `chatty remove-contact bob` | list or remove contacts |
| `chatty group create friends bob carol`, `chatty group add friends dave` | groups |
| `chatty direct` | chat without a relay (`direct on`, `direct off`) |
| `chatty tor` | reach your relay only through Tor (`tor on`, `tor off`) |
| `chatty host` | make this computer the relay (`--onion`: as a Tor onion service, with no IP address) |
| `chatty serve` | run the relay on its own, without chatting |
| `chatty relay` | show your relay; `chatty relay HOST --port N --fingerprint F` sets it |
| `chatty chat HOST` | chat on another relay once |
| `chatty guard` | see how Chatty's memory is protected |
| `chatty guard watch on`, `chatty guard watch off` | whether Chatty may look at other programs for spy tools |
| `chatty guard devices on`, `chatty guard devices off` | the same for connected devices |
| `chatty guard lock` | move Chatty's program where only an administrator can change it (`--undo` moves it back) |
| `chatty guard install`, `chatty guard remove` | turn the kernel guard on or off (Linux) |
| `chatty reanchor` | trust `store.json` again after restoring a backup on purpose |

`chatty help COMMAND` shows a command's options. The connecting commands are
explained in [Connecting to your friends](connecting.md), the guard in
[How Chatty protects its memory](memory-protection.md).

## If the window doesn't suit you

- **Nothing should move:** set `CHATTY_STILL=1`.
- **Screen readers:** `chatty chat --simple` gives you a plain prompt instead
  of the full-screen view.
- **Git Bash:** start Chatty with `winpty chatty`, or your passphrase may
  show as you type it.
- **Colours:** the rings of light need a terminal with 24-bit colour (Windows
  Terminal, and most on Linux). Others get the same window in plainer colours.
- **Small windows:** below 64 by 22, or without a terminal, the first run asks
  three plain questions instead of showing its pages, and sets up a relay.

## Settings

There is no settings file to edit. What you choose with `chatty direct`,
`chatty tor` and `chatty guard` is kept in your signed contact list. These
environment variables change how Chatty runs:

| Variable | |
|---|---|
| `CHATTY_HOME` | the folder with your keys and contacts, instead of `~/.chatty` (or `--home` for one command) |
| `CHATTY_STILL=1` | nothing moves on the screen |
| `NO_COLOR=1` | no colours |
| `CHATTY_NO_KEYRING=1` | don't use the [keyring](installing.md#the-keyring) |
| `CHATTY_TOR` | the `tor` program Chatty starts, instead of its own or the one on your PATH |
| `CHATTY_BRIDGES` | the file with your [bridges](connecting.md#where-tor-is-blocked-bridges), instead of `bridges.txt` in your Chatty folder |
| `CHATTY_EXTRA_KNOWN_TOOLS=tool1,tool2` | more programs that make Chatty close when it [watches for spy tools](memory-protection.md#3-watching-for-spy-tools-and-devices) |
| `CHATTY_ALLOW_DEBUGGING=1` | for [debugging Chatty itself](memory-protection.md#debugging-chatty-on-purpose): turns off its checks for debuggers and memory tools |
