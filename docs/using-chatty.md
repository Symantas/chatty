# Using Chatty

Everything you can do once Chatty runs. To install it and add your first
friend, start with the [README](../README.md).

On Windows, Chatty opens in [a window of its own](#the-window-on-windows). On Linux,
and with `chatty --terminal` on Windows, it chats [in the terminal](#in-a-terminal).
Both do the same, unless this page says otherwise.

## The window on Windows

Your chats are on the left, with the last line of each and how many messages are new.
Click one to open it, write below, and press Enter or the arrow to send. A `/` is a
letter like any other here: buttons do what commands do in a terminal.

| Button | |
|---|---|
| Plus, over the chats | your invite code, and adding a friend from theirs; "Make a group instead" is under it |
| Sliders | [Settings](#settings) |
| Lock | lock the window, as Ctrl-L does |
| Paper clip | send [a photo or file](#files); you can also drop one onto the window |
| `...` in a chat with a friend | compare numbers again, clear the chat, remove the friend |
| `...` in a group | add someone, clear the chat |

Notices and warnings are in a chat named "Chatty", which is in the list only when it has
something. A security warning also stands above your messages until you close it.

Adding or removing a friend, and a change to a group, asks for your passphrase each time.
When you compare numbers, neither answer is chosen for you, and Enter alone never says that
they are the same.

| Key | |
|---|---|
| Enter | send, or press the button that Tab chose |
| Tab / Shift-Tab | go through the buttons and fields |
| Up / Down, with nothing typed; Ctrl-N / Ctrl-P any time | next / previous chat |
| Page Up / Page Down, or the wheel | read back |
| Ctrl-V | paste |
| Esc | close a menu, or go back from a page |
| Ctrl-L | lock |
| Ctrl-Q | quit, as closing the window does |
| Ctrl-X, then the word `erase` | [erase your keys](#erasing-chatty) from this computer, at once |

Chatty asks Windows to leave its window out of screenshots and recordings. If this
Windows can't do that, a warning says so. Someone can still take a photo of your screen.

Screen readers can't read this window yet: use
[the simple view](#if-the-window-doesnt-suit-you).

## In a terminal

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
| Ctrl-X, then the word `erase` | [erase your keys](#erasing-chatty) from this computer, at once |

The mouse works too: click a chat, a button or a choice in the menu, turn
the wheel to read back, and right-click to paste. To select text, hold
Shift while you drag.

What you have half typed stays with its chat: open another one, and its own
draft is there instead.

Chatty keeps no history on disk. Messages are only in its window, and go an hour
after you read them, when the window locks, and when you quit. Whatever a friend sends is shown as plain text: it can't add
colours, move the cursor or mess with your terminal.

## Reading a chat

In the window on Windows, what a friend wrote stays inside its bubble, and your own bubbles
are blue and on the right. In a terminal, every row of what a friend wrote starts with a `│`.
So no part of a message can pass for a line of somebody else's. In the simple view,
the rows after the first are set in. Long runs of spaces are shortened.

A chat keeps 2,000 lines. When it is full, the oldest line goes of whoever wrote the
most there: nobody can push out what others wrote by writing a lot. The first line
of the chat then says how many are gone, and whose they were.

## When you leave the window

- **Covered.** While another window is in front, Chatty hides your chats and
  says only how many new messages there are. Come back, and they are there
  again. In a terminal, not every one tells Chatty that you left: in tmux, turn on
  `focus-events`.
- **Locked.** After 10 minutes without a key or click, or at once with Ctrl-L,
  Chatty asks for your passphrase. Friends can still reach you meanwhile, for the
  rest of [the day](#once-a-day). The
  messages you had read are gone after that. Those you haven't read wait for
  you, and so does what you had half typed: encrypted, until your passphrase opens
  them ([what that can't hide](memory-protection.md#what-a-locked-window-still-holds)).
  A passphrase you leave half typed is forgotten after a minute. It also locks when the computer
  goes to sleep, when you lock your desktop, and when another user comes to the
  front ([how, and where it can't](memory-protection.md#when-the-computer-sleeps-or-you-lock-it)).
- **Cleared.** A message goes an hour after you read it: after it was on the
  screen, and you did something. "Clear this chat" in its `...` menu, or `/clear`, forgets a chat at once, with what you
  had half typed there, and
  `/clear all` every chat. Your friends keep their own copies. Security warnings
  stay in Home (in the window: "Chatty") until you clear it.

An invite code you copy from Chatty leaves the clipboard after 5 minutes, if
Chatty still runs and you copied nothing else. On Windows it stays out of the
clipboard's history and off your other devices. On Linux, Chatty asks for that
where `wl-copy` can pass it on.

### Once a day

Chatty needs your passphrase once a day, also if its window never locks: the key that shows friends that it's you counts for a
day only ([why](how-it-works.md#the-helper-key)). Every time you unlock the window, a new day begins.

- An hour before, it tells you. To get it done then, lock Chatty with Ctrl-L and type your passphrase.
- Ten minutes before, the window locks.
- If you don't type it in time, you go offline: friends can't reach you, and chats that are open end. Type it, and
  you are online again.

The simple view and plain output can't ask for it. They tell you, and go offline after a day: leave with `/quit`,
and start Chatty again.

**The clocks have to be right,** on your computer and your friend's. If they differ too much, you can't connect, and
Chatty says so: check the date, the time and the time zone on both. Don't set a clock back for longer than you must, as
[old keys count again](how-it-works.md#threat-model) then.

### In the simple view

The simple view (`--simple`) and plain output can't cover, lock or clear anything: what they print
stays in your terminal. Only the clipboard is looked after there too.

You can change the times, or turn each of these off: see [Settings](#settings).

## Commands in a terminal's chat

If you'd rather type than use the menu. (In the window on Windows there are no commands,
only buttons.)

| Command | |
|---|---|
| `/to bob`, `/to friends` | switch to a contact or group |
| `/msg bob hi` | send one message without switching |
| `/send photo.jpg`, `/send bob photo.jpg` | send a photo, without its hidden details |
| `/send! report.pdf`, `/send! bob report.pdf` | send any other file, as it is |
| `/clear`, `/clear all` | forget the messages of this chat, or of all, in this window, and what is half typed there |
| `/lock` | hide the chats until you type your passphrase |
| `/offline`, `/online` | [appear offline](#appearing-offline), and show yourself again |
| `/invite` | your invite code and safety number |
| `/add chatty3....` | add a friend from their invite code |
| `/verify bob` | show both safety numbers again |
| `/remove bob` | forget a contact |
| `/newgroup friends bob carol`, `/groupadd friends dave` | groups (each member creates the same group on their side) |
| `/contacts`, `/help`, `/quit` | |

A change to your friends or groups needs your passphrase each time: Chatty asks for it on a page of its own, and Esc leaves
everything as it was. The simple view and plain output can't ask, and name the command for a terminal instead.

If a contact and a group share a name, `@bob` means the contact and `[bob]`
the group, as in `/msg @bob hi`.

## Files

**In the window,** click the paper clip. A strip above the writing line then asks "Send photo.jpg to bob?"
and says whether hidden details are removed. Or drop a file onto the window: then Windows' own message
box asks that, and shows the file's folder too. Nothing goes before you say yes, for each file.

- The strip's button takes no click or Enter in the first half second, and none from a program that
  moves your mouse or types for you, such as one for remote help.
- A file on another computer in your network can't be dropped: pick it with the paper clip.
- Chatty's own files can't be sent, except those that you received.

**In a terminal,** send a photo with `/send photo.jpg`, or type `/send ` and drop the photo onto
the terminal.

Files up to 1 GB go in the background while you keep
chatting, as fast as both connections allow (up to about 24 MB/s).

A JPEG, PNG or WebP photo (up to 100 MB) goes out without what its file says
about you: where and when it was taken, the camera, the author, small copies
and videos inside it. Your own file stays as it is. Colour profiles go too, so
some photos look a little duller. What can't be removed is what the picture
shows, and traces in the picture itself, such as those of the camera or a
hidden watermark.

Chatty can't clean other kinds of files (documents, videos, iPhone's HEIC
photos), and they can hold your name, your place or your device. The same goes for
a photo that is damaged, unusual or too large. In the window, the strip says so, and
its button is "Send as it is". In a terminal, `/send` refuses them. If you want to send one anyway,
use `/send!`: it goes out as it is, with all its hidden details. For a HEIC photo, save it as a JPEG first.

Your friend never sees the file's name on your computer: it arrives as
`photo.jpg`, or as `file.pdf` for a PDF. A document can still hold its name, or
yours, inside.

Files from friends are saved to `Downloads/chatty/<friend>/` in your home
folder (or `~/.chatty/received` if you have no Downloads folder). A
[profile](#separate-profiles) keeps them in `~/.chatty-profiles/<name>/received`. Chatty
never opens or runs them, and never overwrites anything: a second
`photo.jpg` becomes `photo (1).jpg`. The usual kinds of files that run
something when opened, such as programs, installers, web pages and older Office
documents, get a `_` added (`setup.exe_`, `letter.doc_`), and on Windows every file is marked as downloaded from the
internet, so Windows warns before opening it. Treat them like email
attachments.

While Chatty is locked, it saves at most 1 GB of files from each friend, so that nobody can fill or wear out your disk while
you are away. What is beyond that is refused, also in the middle of a file, and you see a notice. Your friend is told only that
you take no more files right now, and can send it again later.

To change the size limit, start the chat with `chatty chat
--max-file-size 4000` (in MB). Both of you need the same setting.

## Appearing offline

Turn off "Friends can reach you" in the Settings of the window. In a terminal, type `/offline`
(it is in the menu too). Or start with `chatty chat --offline`. That takes your address off Tor. Nobody can reach you, not even with your
invite code, and Chatty contacts nobody.

When you write to someone, Chatty connects to them first, which can take a
minute. **They then see that you are online**, and can answer, until you leave,
or appear offline again. In a group, that goes for every member. A friend who
also appears offline can't be reached.

The same switch, or `/online`, shows you to everybody again. Switching either way restarts Tor, so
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

In the window, Settings has your profiles: open one, or make a new one, there.
Without `--profile` you get the default one, which you have already. When you
make another, Chatty asks for the passphrase of each one you have, to be sure
that the new username is not taken there, and to use the same
[bridges](connecting.md#where-tor-is-blocked-bridges).

Chatty keeps them apart: each has its own Tor, with its own way into the
network, its own certificate and its own folder for files. A copied profile,
with the same key or address, does not start. Each is a folder in
`~/.chatty-profiles`, beside that of the default one, `~/.chatty`. (With another
folder in `CHATTY_HOME` or `--home`, they are beside that, with `-profiles` added to
its name.) Versions up to 0.7 kept them in `~/.chatty/profiles`: the next start moves
them, and one that is open, or can't be moved, stays there and works until a later start.

The rest is up to you:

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
| `chatty guard` | see the protections, and which are on (some are known only once you unlock Chatty: the chat names those that are missing) |
| `chatty guard on`, `chatty guard off` | turn [all of it](memory-protection.md) on or off, in one step |
| `chatty guard cover on`, `chatty guard cover off` | whether your chats are covered while another window is in front |
| `chatty guard lock-after 30` | lock after 30 minutes without a key or click, instead of 10 (`0`: only when you lock it) |
| `chatty guard clear-after 15` | messages go 15 minutes after you read them, instead of 60 (`0`: only when it locks or you quit) |
| `chatty guard watch on`, `chatty guard watch off` | whether Chatty may look at other programs for spy tools |
| `chatty guard devices on`, `chatty guard devices off` | the same for connected devices |
| `chatty guard erase on`, `chatty guard erase off` | whether Chatty erases your key [after it finds a debugger](#erasing-chatty) |
| `chatty guard lock` | move Chatty's program where only an administrator can change it (`--undo` moves it back) |
| `chatty guard install`, `chatty guard remove` | turn the kernel guard on or off (Linux) |
| `chatty passphrase` | change your passphrase |
| `chatty recovery-code` | [tie your key to this computer](installing.md#your-key-and-your-computer), or get a new recovery code |
| `chatty recover` | open your key on a new computer, with your recovery code |
| `chatty wipe` | [erase Chatty](#erasing-chatty) from this computer |
| `chatty reanchor` | trust `store.json` again after restoring a backup on purpose |

`chatty help COMMAND` shows a command's options. The connecting commands are
explained in [Connecting to your friends](connecting.md), the guard in
[How Chatty protects its memory](memory-protection.md).

## Erasing Chatty

`chatty wipe` erases your key, contacts, groups, settings and address on Tor from
this computer. It shows what will go, and you type `erase` to agree. It needs no
passphrase: whoever can start Chatty as you could delete the files anyway.

- **Files you received** stay unless you say yes when it asks (or add
  `--received`). A yes takes everything directly in the folders named after your
  friends, also what you put there yourself. Anything else in `Downloads/chatty`
  stays.
- **The program** stays unless you say yes (or add `--program`). Your other
  profiles stay unless you add `--all`.
- **Files that aren't Chatty's** are never touched, wherever they are. Links
  aren't followed. What stays in Chatty's folder is listed. A `bridges.txt` you
  put there for Chatty does go.
- **If it is cut short,** by a power cut for example, the next start of Chatty
  finishes it before anything else. If it was to take received files, the program
  or other profiles too, that start asks you once more. Without a yes they stay,
  and Chatty says how to erase them.

While a Chatty is open in the same folder, `chatty wipe` erases nothing and says
so: close that one first. In a script, add `--yes`.

In the window, "Erase your keys from this computer" at the end of Settings does what the
panic key does.

**The panic key.** In the chat, also while it is locked, press Ctrl-X and
type `erase` within 10 seconds. There is no other question. Your key goes first,
then the rest; received files, the program and other profiles stay. Any other key
goes back to your chats, and pasting the word does nothing. The simple view has
no panic key. If a second Chatty has the same folder open, close it and run
`chatty wipe`, as it may write there again.

**After a debugger.** With `chatty guard erase on`, Chatty also erases itself
when it finds a debugger attached to it while your chats are open. It is off
unless you turn it on. Chatty wipes its keys from memory at once, then counts
down 60 seconds, in which Ctrl-C stops the erase. Nothing else sets it off, and
certainly not a program that only has a spy tool's name. More in
[How Chatty protects its memory](memory-protection.md#erasing-your-key-after-a-debugger).

### What erasing can't do

- **Reach copies elsewhere:** backups, snapshots, synced folders, and the spare
  parts of an SSD, where even overwritten data can remain. That is why the key and
  its secret in the keyring go first: without them, old copies of the rest can't
  be opened. A copy of the key itself can still be opened with your passphrase
  and, if it was [tied to this computer](installing.md#your-key-and-your-computer),
  your recovery code or an old copy of the keyring. Destroy the code and such
  copies too.
- **Undo a theft.** A key that was copied before stays copied. Erasing helps
  against what comes later: make a new identity, and tell your friends on another
  channel.
- **Hide that Chatty was here.** The system keeps records of its own, such as
  which programs ran, and your friends have their copies of your messages.

## If the window doesn't suit you

- **Nothing should move:** set `CHATTY_STILL=1`.
- **Screen readers:** `chatty chat --simple` gives you a plain prompt in the terminal instead
  of the window or the full-screen view.
- **The terminal instead of the window:** `chatty --terminal`, on Windows.
- **Git Bash:** start Chatty with `winpty chatty`, or your passphrase may
  show as you type it.
- **Colours:** the rings of light need a terminal with 24-bit colour (Windows
  Terminal, and most on Linux). Others get the same window in plainer colours.
- **Small terminals:** below 64 by 22, or without a terminal, the first run asks
  plain questions instead of showing its pages.

## Settings

In the window, Settings is under your chats:

| | |
|---|---|
| Chatty Guard | whether [the extra layers](installing.md#turning-protection-on) are on, what is missing, and turning them on or off |
| Friends can reach you | off: you [appear offline](#appearing-offline) |
| When you switch to another window | hide the chats until you come back, lock Chatty until you type your passphrase, or do nothing |
| Lock when unused | after 10 or 30 minutes, or never by itself |
| Forget messages you have read | after 15 minutes or an hour, or when it locks |
| Passphrase, Recovery code | change it, or make a new code |
| Bridges | [for where Tor is blocked](connecting.md#where-tor-is-blocked-bridges) |
| Profiles | [open or make one](#separate-profiles) |

Everything else, such as other times, `guard watch`, `guard devices` and `guard erase`, is a
[command in the terminal](#commands-in-the-terminal), on Windows too.

There is no settings file to edit. What you choose there, or with `chatty guard` and `chatty bridges`
is kept in your signed contact list, so only your passphrase changes it. These
environment variables change how Chatty runs. Any program of yours can set one, so
none turns a protection off unseen: where one matters, Chatty names it.

| Variable | |
|---|---|
| `CHATTY_HOME` | the folder with your keys and contacts, instead of `~/.chatty` (or `--home` for one command) |
| `CHATTY_STILL=1` | nothing moves on the screen |
| `NO_COLOR=1` | no colours |
| `CHATTY_NO_KEYRING=1` | don't use the [keyring](installing.md#the-keyring) |
| `CHATTY_TOR` | the `tor` program Chatty starts, instead of its own or the one on your PATH |
| `CHATTY_BRIDGES` | the file with your [bridges](connecting.md#where-tor-is-blocked-bridges), instead of those in your store |
| `CHATTY_EXTRA_KNOWN_TOOLS=tool1,tool2` | more programs that make Chatty close when it [watches for spy tools](memory-protection.md#3-watching-for-spy-tools-and-devices) |

`CHATTY_COVER`, `CHATTY_LOCK_AFTER` and `CHATTY_CLEAR_AFTER` no longer change anything:
choose these with `chatty guard`, as above.
