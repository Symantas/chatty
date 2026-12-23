# Using Chatty

Everything you can do once Chatty runs. To install it and add your first
friend, start with the [README](../README.md).

## The window

Your chats are on the left: Home (your invite code and notices), then each
contact and group, with unread counts. `●` marks friends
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
| Up / Down, while typing | what you sent in this chat before |
| F1 | the menu, with help in it |
| Ctrl-L | lock the window |
| Ctrl-Q | quit |

The mouse works too: click a chat, a button or a choice in the menu, turn
the wheel to read back, and right-click to paste. To select text, hold
Shift while you drag.

What you have half typed stays with its chat: open another one, and its own
draft is there instead.

Chatty keeps no history on disk. Messages are only in its window, and go an hour
after you read them, when the window locks, and when you quit. Whatever a friend sends is shown as plain text: it can't add
colours, move the cursor or mess with your terminal.

## When you leave the window

- **Covered.** While another window is in front, Chatty hides your chats and
  says only how many new messages there are. Come back, and they are there
  again. Not every terminal tells Chatty that you left: in tmux, turn on
  `focus-events`.
- **Locked.** After 10 minutes without a key or click, or at once with Ctrl-L,
  Chatty asks for your passphrase. Friends can still reach you meanwhile. The
  messages you had read are gone after that. Those you haven't read wait for
  you, and so does what you had half typed.
- **Cleared.** A message goes an hour after you read it: after it was on the
  screen, and you did something. `/clear` forgets a chat at once, and
  `/clear all` every chat. Your friends keep their own copies. Security warnings
  stay in Home until you clear it.

An invite code you copy from Chatty leaves the clipboard after 5 minutes, if
Chatty still runs and you copied nothing else. On Windows it stays out of the
clipboard's history and off your other devices. On Linux, Chatty asks for that
where `wl-copy` can pass it on.

The simple view (`--simple`) and plain output can't do any of this, except for
the clipboard: what they print stays in your terminal.

You can change the times, or turn each of these off: see [Settings](#settings).

## Commands in the chat

If you'd rather type than use the menu:

| Command | |
|---|---|
| `/to bob`, `/to friends` | switch to a contact or group |
| `/msg bob hi` | send one message without switching |
| `/send photo.jpg`, `/send bob photo.jpg` | send a photo, without its hidden details |
| `/send! report.pdf`, `/send! bob report.pdf` | send any other file, as it is |
| `/clear`, `/clear all` | forget the messages of this chat, or of all, in this window |
| `/lock` | hide the chats until you type your passphrase |
| `/offline`, `/online` | [appear offline](#appearing-offline), and show yourself again |
| `/invite` | your invite code and safety number |
| `/add chatty2....` | add a friend from their invite code |
| `/accept bob` | let in a friend who tried to connect |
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
folder (or `~/.chatty/received` if you have no Downloads folder). A
[profile](#separate-profiles) keeps them in `~/.chatty/profiles/<name>/received`. Chatty
never opens or runs them, and never overwrites anything: a second
`photo.jpg` becomes `photo (1).jpg`. The usual kinds of files that run
something when opened, such as programs, installers, web pages and older Office
documents, get a `_` added (`setup.exe_`, `letter.doc_`), and on Windows every file is marked as downloaded from the
internet, so Windows warns before opening it. Treat them like email
attachments.

To change the size limit, start the chat with `chatty chat
--max-file-size 4000` (in MB). Both of you need the same setting.

## Appearing offline

`/offline` in the chat (it is in the menu too), or `chatty chat --offline` from
the start, takes your address off Tor. Nobody can reach you, not even with your
invite code, and Chatty contacts nobody.

When you write to someone, Chatty connects to them first, which can take a
minute. **They then see that you are online**, and can answer, until you leave,
or type `/offline` again. In a group, that goes for every member. A friend who
also appears offline can't be reached.

`/online` shows you to everybody again. Switching either way restarts Tor, so
files on their way are cut off.

Friends who saw you online see you go. Start with `--offline` if nobody is to
know that you were there.

## Separate profiles

A profile is a second you: another name, key, passphrase, contacts and address
on Tor. Use one for each circle of people that should not learn of the others.

```sh
chatty profile create work    # make it (the name is for you: friends never see it)
chatty --profile work         # open it
chatty profile                # list them
```

Without `--profile` you get the default one, which you have already. When you
make another, Chatty asks for the passphrase of each one you have, to be sure
that the new username is not taken there, and to use the same
[bridges](connecting.md#where-tor-is-blocked-bridges).

Chatty keeps them apart: each has its own Tor, with its own way into the
network, its own certificate and its own folder for files. A copied profile,
with the same key or address, does not start. The rest is up to you:

- **Don't be online with both at once.** Whoever has both invite codes can see
  them come and go together. Chatty asks before it does that.
  [Appearing offline](#appearing-offline) with one of them is fine. Using one right after the
  other, day after day, shows a pattern too.
- **Don't give both codes to one person**, or to people who compare what they
  know. Your way of writing, the same photo or the same hours can also tell.
- **The clipboard is shared.** Look at a code before you send it: it could be the
  other profile's.
- **On this computer they are not hidden.** The names of your profiles are the
  names of folders, other programs can see them while Tor runs, and with a keyring
  they are in it as well. Usernames and contacts are encrypted. Pick profile names
  that say nothing.

## Commands in the terminal

| Command | |
|---|---|
| `chatty` | chat; the first time, set Chatty up |
| `chatty invite` | show your invite code and safety number |
| `chatty add CODE` | add a friend from their invite code |
| `chatty contacts`, `chatty remove-contact bob` | list or remove contacts |
| `chatty group create friends bob carol`, `chatty group add friends dave` | groups |
| `chatty chat --offline` | chat, but [appear offline](#appearing-offline) |
| `chatty profile` | list your [profiles](#separate-profiles); `profile create work` makes one |
| `chatty --profile work` | open that profile; every command takes `--profile` |
| `chatty direct` | your address on Tor; `direct on` makes it, and shows your invite code |
| `chatty bridges` | the [bridges](connecting.md#where-tor-is-blocked-bridges) Chatty reaches Tor through; `set FILE` and `off` change them |
| `chatty guard` | see how Chatty's memory is protected |
| `chatty guard watch on`, `chatty guard watch off` | whether Chatty may look at other programs for spy tools |
| `chatty guard devices on`, `chatty guard devices off` | the same for connected devices |
| `chatty guard lock` | move Chatty's program where only an administrator can change it (`--undo` moves it back) |
| `chatty guard install`, `chatty guard remove` | turn the kernel guard on or off (Linux) |
| `chatty passphrase` | change your passphrase |
| `chatty recovery-code` | [tie your key to this computer](installing.md#your-key-and-your-computer), or get a new recovery code |
| `chatty recover` | open your key on a new computer, with your recovery code |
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
  plain questions instead of showing its pages.

## Settings

There is no settings file to edit. What you choose with `chatty guard` and `chatty bridges`
is kept in your signed contact list. These
environment variables change how Chatty runs:

| Variable | |
|---|---|
| `CHATTY_HOME` | the folder with your keys and contacts, instead of `~/.chatty` (or `--home` for one command) |
| `CHATTY_STILL=1` | nothing moves on the screen |
| `CHATTY_COVER=0` | your chats stay visible while another window is in front |
| `CHATTY_LOCK_AFTER=30` | lock after 30 minutes without a key or click, instead of 10 (`0`: only when you lock it) |
| `CHATTY_CLEAR_AFTER=15` | messages go 15 minutes after you read them, instead of 60 (`0`: only when it locks or you quit) |
| `NO_COLOR=1` | no colours |
| `CHATTY_NO_KEYRING=1` | don't use the [keyring](installing.md#the-keyring) |
| `CHATTY_TOR` | the `tor` program Chatty starts, instead of its own or the one on your PATH |
| `CHATTY_BRIDGES` | the file with your [bridges](connecting.md#where-tor-is-blocked-bridges), instead of those in your store |
| `CHATTY_EXTRA_KNOWN_TOOLS=tool1,tool2` | more programs that make Chatty close when it [watches for spy tools](memory-protection.md#3-watching-for-spy-tools-and-devices) |
| `CHATTY_ALLOW_DEBUGGING=1` | for [debugging Chatty itself](memory-protection.md#debugging-chatty-on-purpose): turns off its checks for debuggers and memory tools |
