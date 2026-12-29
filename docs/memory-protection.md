# How Chatty protects its memory

While Chatty runs, your keys are in its memory. It has to be so: it needs them
for every message. This page says how Chatty keeps other programs away from
them, and what it can't stop. `chatty guard` shows what is on for you.

| Layer | When | What it does | Code |
|---|---|---|---|
| [1. Closed to other programs](#1-closed-to-other-programs) | always | keeps your other programs from reading Chatty's memory, and your keys out of swap and crash dumps | `hardening.rs`, `locked.rs`, `alloc.rs` |
| [2. Watching itself](#2-watching-itself) | always | notices a debugger, changed or injected code, and changed keys | `integrity.rs`, `integrity/` |
| [3. Watching for spy tools and devices](#3-watching-for-spy-tools-and-devices) | with Chatty Guard on | notices programs and devices that can read other programs' memory | `integrity.rs`, `integrity/`, `hardware.rs` |
| [4. The kernel guard](#4-the-kernel-guard-linux) | with Chatty Guard on, Linux | makes the kernel keep out other programs, root's included | `guard.rs`, `bpf/` |
| [5. Limits for each part](#5-limits-for-each-part-linux-and-windows) | always in a chat | keeps someone who gets into one part of Chatty from the rest, and from your computer | `sandbox.rs`, `sandbox/` |

What Chatty does when layer 2 or 3 finds something depends on how much it proves:

| Chatty | when it finds | why |
|---|---|---|
| **stops:** wipes your keys and what its window shows from memory, fills the registers it used with random bits, says what it saw (up to ten things), exits with status 70 | a debugger; changed or injected code; a changed key; a program that has Chatty's memory open; a kernel module that copies all memory; a device that can read all memory; that the kernel guard saw Chatty being debugged or profiled; that its own watchdog was halted, or kept from seeing | something reached Chatty, or can |
| **locks its chat window** | a known memory tool that is running, but leaves Chatty alone | it may be there for something else, and Chatty is closed to it. If it does reach for Chatty, Chatty stops |
| **tells you** | a new keyboard, or a new device that isn't known to reach Chatty's memory; on Linux, a program that only has the name of a memory tool | it is probably yours, or proves nothing |

None of this erases anything from the disk, unless you
[choose that](#erasing-your-key-after-a-debugger).

Where there is no window that can lock, as before you unlock your keys and in
the simple screen, Chatty stops instead.

## 1. Closed to other programs

**The process.** Before Chatty asks for your passphrase, it closes itself:

- **Fixed code** (Linux 6.10 and later): from before its first thread, no data in Chatty's memory can
  become a program, and Chatty's own code can't be changed or replaced from inside. A mistake in
  Chatty is worth less that way. The processor also doesn't guess ahead for Chatty in the two ways
  that a program can refuse. `chatty guard` says whether your Linux can do this.
- **Linux:** no core dumps, and other programs of yours can't attach a debugger
  or read its memory (`PR_SET_DUMPABLE` 0, as `ssh-agent` does). Chatty doesn't
  unlock your keys while a debugger is attached.
  Once its program is [locked](installing.md#locking-the-program), nobody but root
  can read the program file, and Linux closes Chatty like this from its first
  instruction. Chatty is also two processes: a small starter closes itself, then
  goes on in a second process and only waits for that. So whoever only opened the
  first one's memory to read finds nothing in it; what they changed there would go
  along. If a locked Chatty was opened as it started all the same, your keys stay
  locked. End one of the two, and the other ends too. If you don't
  lock the program, there is still a moment as Chatty starts when another program
  of yours can change what the starter does, and `chatty guard` names the locked
  program as missing.
- **Windows:** other programs of yours may only see Chatty, wait for it and end
  it, as with KeePassXC. Its threads they may only see and wait for, from the
  moment each one starts. Tor, which Chatty starts, is closed right after its
  start, but not the program Tor uses for bridges. No code is generated at
  run time (Arbitrary Code Guard), and no hook DLLs or DLLs from network shares
  are loaded. Once Chatty has started, only DLLs signed by Microsoft load.
  Crash reports are asked to leave out the heap.

  A program can only close itself once it runs, so on Windows `chatty.exe` is
  two processes: a small starter creates the real Chatty, closed from its first
  instruction, and then only waits for it. End one, and the other ends too.
  `chatty guard` says whether that worked ("closed from the start"). If it didn't,
  your keys stay locked.

**Your keys.** Your identity key is in memory only while you unlock Chatty or confirm a change of your
contacts, and is wiped right after. A chat signs with a [helper key](how-it-works.md#the-helper-key) instead, which
counts for a day. For up to an hour after an unlock there are two: the old one signs until the full hour. Your identity key,
the helper keys, the two current keys of each chat, the key to your contact list
and the keys of the window (they [encrypt what it holds](#what-a-locked-window-still-holds)) each have a page of memory to themselves:

- between two pages that nobody can touch, so a read or write past the end
  crashes Chatty instead of leaking the key;
- locked in RAM, so never written to swap, and left out of dumps and child
  processes. Windows can lock it only while Chatty uses the key; in between,
  what it might write there is encrypted (see below). If your system refuses to
  lock all keys, Chatty says so as it starts;
- readable only for the moment Chatty uses the key;
- sealed with a keyed hash, checked before and after every use and every two seconds, so a
  change behind Chatty's back shows;
- checked once more in what is signed with them: a signature that a changed bit spoiled never
  leaves Chatty, as it could give the key away;
- on Linux 5.14 or later, where `memfd_secret` is enabled, taken out of the
  kernel's own map of memory. The computer then doesn't hibernate while Chatty
  is open. Chatty has 64 such pages ready before it asks for your passphrase.
  Where it can't get them, because a program may lock little memory
  (`ulimit -l`), your keys stay locked, and Chatty says why. In a very large
  chat, keys past those 64 get such a page only while the limit allows;
  `chatty guard` says so if one didn't. Where the kernel doesn't offer such
  memory at all, Chatty goes on without it, and `chatty guard` names that too;
- on Windows, encrypted between uses with a key that only the Windows kernel
  has.

A key for a single message lives in ordinary memory while it's in use. The
keys that Chatty works out ahead when messages go missing are guarded like the
others, except while it works them out; normally there are none.

**Tor.** Chatty's Tor holds the key of your address and the addresses of your
friends, and lyrebird your [bridges](connecting.md#where-tor-is-blocked-bridges).
On Linux, Chatty copies both programs into memory, seals the copy so that
nobody can change it, and allows it to be run but not read. Linux then closes
them to your other programs from their first instruction. After each start Chatty
tries to read them itself, as another program would, and ends them if it can.

- A script that `CHATTY_TOR` names can't be started this way, nor can any
  program where the system forbids programs in memory (`vm.memfd_noexec=2`).
  Tor then runs as it is, and the line on your protection says that its memory
  is open.
- If you run Chatty as root, only root's programs could read Tor anyway, and
  Chatty can't tell whether it's closed.
- On Windows Chatty closes Tor right after its start, so your other programs can
  open it in between. On macOS Chatty doesn't close Tor's memory. The line on
  your protection says so on both.

**Everything else.** Every block of memory that Chatty frees is overwritten with
zeros first, also the copies that libraries make.

## 2. Watching itself

Chatty checks itself as it starts, and then every two seconds:

- **Is a debugger attached,** to any of its threads?
- **Is the code still the same?** Chatty hashes its own code and that of every
  library it loaded, and compares. On Linux it also compares them with the files
  on disk at the start, so a change made before that shows too. A locked program
  can't be read, so it is compared with the hashes that root wrote down when it was
  installed (`chatty.sums`, next to it), and Linux says whether every page of its code
  is still the file's own. On Windows it asks then whether anyone wrote to Chatty's own
  code since it was loaded. Code it can't check keeps the keys locked.
- **Is there code that doesn't belong?** That is executable memory that no file
  backs, or a library from outside the system's folders. On Linux also code
  from a deleted file and kernel probes (uprobes), on Windows also threads that
  started outside every program file, or go on hiding where they started.
- **Are your keys unchanged?**
- **Can it still see?** On Linux, another program of yours could lower how many
  files Chatty may open, so that it finds nothing because it reads nothing. Or
  whoever starts Chatty could put something else in place of `/proc`, where it
  looks. A look that couldn't read what it needs counts as a sign of tampering,
  and so does a lowered limit.

Before you type your passphrase, Chatty also names code that was loaded into it
from outside (`LD_PRELOAD`, `LD_AUDIT`, `/etc/ld.so.preload`; on Windows, DLLs from
outside Windows' folders). On Linux it says too if it runs in a user namespace: a
part of the system where the program that made it has an administrator's rights, as
in some containers and sandboxes. (It says nothing of a process namespace alone: only
an administrator can make one.) It then asks whether to go on.

**No watchdog, no keys.** Chatty doesn't unlock your keys if this watching could
not start, or has stopped looking, and says why. While it's open, a second thread
checks that the first still looks, and so does the chat itself, in case both were
halted or get no time from the processor. They go by the clock. If there was no
look, Chatty stops: after about five seconds if a debugger did it, otherwise after
half a minute. Time in which all of Chatty was halted, as with Ctrl-Z or while the
computer sleeps, doesn't count. Shorter waits are added up: what they take beyond five
seconds each may be a minute together, and is given back slowly while looks come on time.

**The next start tells you.** When Chatty stops itself, it writes what it found, and when,
to a file named `attack-note` in its folder. The next start shows that before it asks
for your passphrase, and removes the file once your keys are open. Your key file isn't
touched. The note is a help, not proof: any program of yours can write such a
file or delete it, and a debugger that halts all of Chatty at once keeps it from
being written. A note can't stop Chatty from starting.

## 3. Watching for spy tools and devices

Chatty looks at other programs and at devices if you turn
[Chatty Guard](installing.md#turning-protection-on) on: with Enable in the window, or on the
page that a terminal shows first.
These commands turn them off by themselves:

```sh
chatty guard watch off      # other programs (or on)
chatty guard devices off    # devices (or on)
```

Before 0.5, devices were looked at only if you turned that on. If you upgrade
and let Chatty look at other programs, it now looks at devices too.

What Chatty sees is not stored and never leaves your computer. Your choice is
kept in your signed contact list, so another program can't change it there.
Chatty can't read that list before you type your passphrase. So if you turned
the first one off, a file named `not-watching` next to the list says so until then.
Any program could have put that file there, so Chatty asks you before you type
your passphrase, each time. A script has to answer that, too: `y` on a line before
the passphrase.

**Programs.** Chatty looks for:

- **a known memory tool running,** even one that leaves Chatty alone. The chat
  window locks, or Chatty stops, and your keys can't be unlocked until you close
  the tool: Cheat Engine, x64dbg, WinDbg, IDA, Frida, GDB, strace, perf,
  ProcDump, AVML and others (`KNOWN_TOOLS` in `integrity/tools.rs`). Add your
  own with `CHATTY_EXTRA_KNOWN_TOOLS=tool1,tool2`. Chatty looks every two seconds, and
  another program of yours can hold a look up for a few seconds. A tool that runs only in
  between is not seen, but layer 1 still refuses it your keys;
- **a program of yours that holds Chatty's memory open.** Chatty stops: `/proc/<pid>/mem` on
  Linux, a handle with access to memory on Windows. On Windows that counts from
  the start, as nobody gets one in the usual way. Only if the starter didn't work
  are programs allowed that had one when Chatty started, like the one that started
  it. So are an administrator's that may debug every program. `chatty guard` names programs that Chatty could not look into: Windows'
  own, and those of an administrator.

On Linux, Chatty tells a real tool from a program that only has its name. It
counts as real if it runs from the system's folders and only an administrator
can change it there, or if you added it yourself. Of one that only has the name
Chatty tells you, once, and goes on: any program can take any name, and could
otherwise close your chat. For open memory, Chatty compares the open file itself,
not its path. Chatty also stops for kernel modules that copy all memory (LiME,
fmem), as those can reach it.

Chatty can't look into programs of other users or of the system. `chatty guard`
says how many there are. A program can also read memory without opening a file
(`process_vm_readv`), which leaves nothing to find: layer 1 refuses that to your
other programs, and the kernel guard to root.

**Devices.** A card in a PCI Express or Thunderbolt slot can read all of your
computer's memory without any program, and a gadget can pose as a keyboard.
While Chatty is open, it

- tells you about a new keyboard;
- tells you about a new PCI device, or stops if your computer can't keep that
  device out of its memory;
- stops for a known memory-reading board, there from the start or not.

`chatty guard` also shows whether your computer's own protections are on (Kernel
DMA Protection or IOMMU, Secure Boot, driver checks, Memory integrity), and how
to turn them on. They matter more than this check: a disguised board that was
put in while the computer was off looks like any other.

## 4. The kernel guard (Linux)

Layers 1 to 3 run as you, so root can get past them. The kernel guard is a small
eBPF program that runs inside the kernel. While it's on, the kernel refuses
every other process, root's included, that wants to debug or profile Chatty or
open its memory (`ptrace`, `/proc/<pid>/mem`, `process_vm_readv`, `perf` and the
like). It also refuses to let them lower Chatty's limits (`prlimit`), choose when
its threads run (`sched_setscheduler`) or halt it (`kill -STOP`), which could keep
its watchdog from looking. Ctrl-Z still works, and so does ending Chatty.

It's on by default where your system can run it: Chatty offers it the first time
you open it, together with [locking the program](installing.md#locking-the-program).
It then loads at every start. You can also turn it on or off yourself:

```sh
chatty guard install          # load it, until the next restart
chatty guard install --boot   # load it at every start
chatty guard remove
```

- **It asks first.** Chatty says what the guard does, then loads it through
  `sudo` (or `pkexec`), so you never give your password to Chatty.
- **It moves Chatty to where only an administrator can change it,** to
  `/usr/local/bin/chatty`, as `chatty guard lock` does. In your home folder,
  malware could swap the program and be started as root. `~/.local/bin/chatty`
  then leads there, so you start Chatty as before.
- **The kernel checks it first.** An eBPF program runs only after the kernel has
  made sure that it ends and touches no memory it wasn't given. A kernel module
  gets no such check, so a bug in one can take the computer down.
- **It covers every Chatty** you start from the same program file, from the first
  instruction. After an upgrade, install it again.
- **It refuses what was prepared before.** Chatty doesn't start in a process that
  is already being debugged or profiled ("Operation not permitted"). A Chatty
  that was open before you installed the guard should be closed and opened again.
- **It limits one kind of profiling for everyone.** While it's on, `perf`
  and tools like it can't follow or copy the stack or registers of every program
  at once (`perf record -a -g`), because Chatty's would be among them. Other
  profiling works.
- **It stays while it matters.** If someone removes the guard, it still protects
  each Chatty that is open until that one closes. Its list of protected programs
  is frozen once it's loaded, for other eBPF programs too.
- **It doesn't take a simple sandbox's word.** Whoever starts Chatty can put it
  in a sandbox (seccomp) that says the guard is on when it isn't. Under such a
  filter `chatty guard` says that it can't tell. (Chatty's [own limits](#5-limits-for-each-part-linux-and-windows) don't count:
  they give no answers.) A sandbox built to deceive can
  hide itself too.
- **It keeps a record.** `chatty guard`, run as root, shows who was refused.
- **`--boot`** adds a systemd service.

It needs a kernel with BPF LSM on (`bpf` in `/sys/kernel/security/lsm`). Many
distributions need `bpf` added to `lsm=` on the kernel command line; `chatty
guard` says so.

On Windows the same needs a driver signed by Microsoft, which Chatty doesn't
have. There are ways around that rule, such as abusing another company's faulty
driver, but they would open the very hole Chatty wants to close.

## 5. Limits for each part (Linux and Windows)

A mistake in Chatty's code could let a stranger run their own code in it. So a chat is four processes, five
with the window on Windows, and each asks the kernel to take away what its work doesn't need. There is no way back, also for Chatty.

| Part | May | May not |
|---|---|---|
| launcher | start Tor and other programs, connect, open files | hold a key; debug, load kernel code, use io_uring, type into your terminal |
| the part with your keys | use its own folder and your terminal, and ask the launcher for what is on a fixed list | connect, start a program, or open any other file by itself |
| network | use connections that it is handed | connect by itself, open a file or your terminal, start a program |
| files | read what it is handed, and use the folder for received files | the same, and no other folder |

- **System calls** (seccomp). Each part but the launcher has a list of those it needs. Any other ends the part at once, and
  Chatty with it. The launcher has a list of what it may not do, because Tor and the other programs that it starts keep
  its limits. No part can go on without its list: if the kernel refuses it, Chatty doesn't start the chat.
- **When they begin.** The launcher and the network part have their limits before you type your passphrase, the other two once
  the chat begins. Unlocking, `chatty setup` and getting a new Tor come before that. Until then the part for files hears only
  the part with your keys, and handles no file. What the program that started Chatty had left open, all four close first.
- **Files** (Landlock, Linux 5.13 or newer). The kernel opens only the folders named for a part. Without Landlock Chatty
  goes on, and `chatty guard` names it. The network part can then read your files as any program of yours can, but not
  change or create any, and the other parts have only their list of system calls.
- **What stays open:** a part can still ask whether a file exists, and how large it is. It can change who may
  open a file only for one that it has open. The launcher can do most of what a program of yours can: what it doesn't
  have is a key or a message. It can also look into other programs of yours, as far as your system lets any program.
  What you copy and paste passes through it, and so does what your system's keyring keeps for Chatty. That is of no use
  without your passphrase and the files in your Chatty folder.
- **Files that you send in a terminal.** The launcher opens whichever file the part with your keys names, as it can't tell what you
  typed, and the part for files reads it out. So hostile code in the part with your keys could read any file that you can read,
  and send it to a friend. It could also read and change your clipboard at any time. With the window on Windows it
  can do neither through the launcher ([below](#the-window-on-windows)).
- **A part that hangs.** Chatty ends when a part has ended, stands still or gives no answer. A file from a slow disk
  fails after a minute, and the chat ends after two without any answer from the part for files. The window can be locked, and the
  panic key works, all that time.
- **Erasing.** The part with your keys has the launcher erase for it. An erase that was cut short is known by a file in
  your Chatty folder, where that part can write too. So the next start finishes by itself only what is in the folder with that
  file. For the program, received files and your other profiles it asks you first, and without a yes they stay.
- **The look at other programs** (above) is the launcher's work, as the part with your keys can't see them. It says every 2
  seconds what it found, also if that is nothing, and Chatty stops when it hears nothing for 30 seconds. Before you unlock
  your keys it looks once more.
- **Tor's socket files** are in your Chatty folder, where any program of yours can put another in their place. So the launcher
  asks Linux who is at the other end, speaks only to the Tor that it started, and tells you if it was another program. If you
  set a script in `CHATTY_TOR`, any program that this script started counts as Tor, and no other. The socket that Tor brings your friends to
  (`inbox.sock`) can be replaced too. Whoever does that learns no message, but can keep your friends from getting through to you, or
  pass everything on and see when they come and how much is said.
- **Your other profiles.** Each has a folder outside that of the default one (`~/.chatty-profiles/<name>`), and a chat in any
  profile reaches only its own. Chatty says at the start if a profile from an earlier version is still in the default one's
  folder, because it is open or can't be moved: until it is moved, hostile code in the part with your keys can read and change
  its files in a chat of the default one, though not open its key without your passphrase for it.
- **How you reach Tor.** Which bridges you use is in your Chatty folder (`bridges.txt`), and so is a file of Tor's that names
  the relays it enters its network through. Hostile code in the part with your keys could change both for the next start, which can show
  your IP address to whoever runs those.
- **No administrator rights from inside.** `sudo` doesn't work in a part, so `chatty guard on` is a command of its own.

**On Windows** a chat has the same four parts:

- The network part and the one for files each run in a container of Windows' own (AppContainer) that is allowed nothing: no
  connection, no file or registry key of yours, no other program. They can't start a program, or use the part of Windows'
  kernel that draws windows. If Windows refuses any of this, Chatty doesn't start the chat, and says why.
- The part for files gets no folder of yours. The one folder where it may write is an empty one that Windows makes for each container
  (`%LOCALAPPDATA%\Packages\chatty.files`). The launcher hands it each file open: one that you send only to read, one that you
  get only to write. The launcher makes and names those, and never sees what is in them. Hostile code in that part could keep a
  file you got open, and change it until the chat ends, also once it is shown as saved.
- The launcher keeps the connections to Tor, which is on this computer, and carries what they say. So it sees which
  addresses you connect to, as Tor does, and no message or key.
- The part with your keys can't start a program by itself once the chat begins. But it keeps your rights, so hostile code in it could
  have Windows or another program of yours start one. The launcher starts Tor, and erases your keys if you
  press the panic key. In a terminal, it also reads the clipboard when you paste, as that takes a program, so what you paste
  passes through it.
- That part needs no connection to anyone, and no files but Chatty's own. But on Windows nothing outside Chatty's own code
  keeps it from others, and `chatty guard` says so. So what is said above of Linux about erasing and about your other profiles doesn't
  hold here: hostile code in that part could change or delete any file of yours, in a chat with any profile.
- Windows doesn't show a container its own threads. So the launcher looks every two seconds whether a program put one into
  either part, and stops Chatty if so, or if it can't tell.
- The program that started Chatty has no way into any part, only into a small process that waits for them.

### The window on Windows

Chatty's own window is a fifth process, in a container of its own that is allowed nothing: no file of yours, no
connection, no other program. Only it uses the part of Windows' kernel that draws windows. The part with your keys gives that up
before it has a key.

- **It only draws.** The part with your keys sends it shapes and text, and gets back keys, clicks and what you paste. The
  window part knows of no chat and no button, and what it says is checked like a stranger's word.
- **It sees what you see and type,** your passphrase too, and keeps neither. When Chatty locks, it wipes its picture. If it
  hasn't said so in time, it is ended, and the chat with it.
- **No terminal has your messages** or your passphrase, and Chatty asks Windows to leave the window out of screenshots.
- **Your keys and clicks count, not messages about them.** Any program can send a window a message that says a key was pressed. Chatty
  asks Windows whether one was. What a program for remote help, or a keyboard on the screen, types and clicks counts, but not as a yes to a file.
- **You confirm each file.** For one that you picked, the window part asks that itself, over all that the part with your keys draws. For
  one that you dropped, the launcher asks, in a message box of Windows. The part with your keys gets a file only after your yes, and can't
  name one itself. The launcher opens none of Chatty's own files, except those that you received.
- **Chatty Guard and profiles** change only within seconds of a key or click of yours, and Windows asks you before the Guard changes.
- **The clipboard** is read by the window part, when you paste.
- **Windows' own window for picking a file** loads DLLs of other programs. So it runs in a process of its own that
  holds no secret, can only name a file, and ends right after.

`chatty guard` shows all this as "sandbox". On Linux it asks the kernel whether each part has a list of system calls that it didn't have when Chatty
started, and rules out more rights. For the folders (Landlock) the kernel shows only that it can limit them, not whether a part is
limited: there it goes by Chatty's word that a part never goes on without.

## What a locked window still holds

Chatty keeps the lines of your chats, your drafts and what you type encrypted in memory,
and decrypts only what it is drawing or working on. When the window locks, it wipes the key for
that, and everything that was drawn. The key is there a second time, encrypted so that
only your identity key opens it, and your passphrase opens that one. What friends write
meanwhile is encrypted as it comes, to a key that Chatty can't read with while it's
locked. Each unlock makes a new key for the window, so one that leaked once opens nothing you keep
later. When you unlock it, Chatty checks that every line is there, unchanged and in order, and
warns you if not.

Chatty writes none of this to the disk, however much a friend sends: a chat holds 2,000
lines at most while it's locked too. A system short of memory can still move some of it to its swap
file, as with any program. Lines are encrypted there, but not what was on the screen.

Your identity key isn't in memory while it's locked. The helper key is, along with the keys of each chat, as friends still
reach you.

What this can't do:

- **The helper key and the keys of your chats stay.** Whoever can read Chatty's memory while it's locked can
  pose as you until the helper key's day is over (and 10 minutes more, where they are connected), also after you unlock Chatty again, and read what is sent
  in the sessions of that moment, until they get new keys.
- **An open window is open.** Until it locks, its key is in memory. Whoever can read
  Chatty's memory then can read your chats.
- **Who and when, not what.** The names of your friends and groups, who wrote how many lines, how
  long they are and when you read them can still be read while it's locked.
- **What you sent and hasn't left yet** stays readable to Chatty, so that it goes out
  while it's locked: messages that wait for a friend's Chatty, or for a command before them. So does the name of
  a file until its last part is sent.
- **A terminal that takes no output,** because you paused it with Ctrl-S, say. Chatty locks
  all the same, and what it had drawn or not yet handed over goes from its memory. But the terminal
  goes on showing what it showed until it takes output again. On Windows, up to 256 bytes that were
  just being handed over can stay in the system's own buffer until then.
- **A terminal** has its own copy of what it showed, which Chatty can't wipe.
- **A lock while your passphrase is being checked.** That passphrase no longer opens
  the window, but your identity key is in memory until the check is done, about as long as unlocking takes.
- **The simple view and plain output** print to your terminal, and can't lock.

## When the computer sleeps, or you lock it

The chat window locks by itself, as with Ctrl-L, when

- **the computer goes to sleep.** It waits until your chats are locked, but not for long:
  about three seconds on Linux, less than two on Windows. If it had to go first, Chatty locks as it wakes;
- **you lock your desktop,** or it locks itself;
- **another user comes to the front,** or your session ends;
- **the clock shows that the computer slept,** also where nobody announced it.

Only the process that starts the others asks the system about these. The part with
your keys gets no new rights for it.

- **Linux:** Chatty hears of them from logind, or elogind, over the system's D-Bus.
  Where there is neither, `chatty guard` says so. Then only the clock and the time
  without a key or click lock it.
- **Some screen lockers tell nobody.** GNOME and KDE do. One such as `i3lock` or `swaylock`
  only does if it's started by `loginctl lock-session`, as with `xss-lock` or
  `swayidle`. Chatty can't see it otherwise.
- **Windows:** Chatty asks once a second whether you locked it, so it may take
  that long. How Windows announces sleep on computers that stay half awake
  (Modern Standby) isn't documented. There the lock screen and the clock count as well.
- **A Chatty that you halted,** as with Ctrl-Z, can't lock. It does once it goes on.
- **Plain lines** (`--simple`) can't lock at all.

### Hibernation

A computer that hibernates writes all its memory to the disk.

- **Linux** doesn't hibernate while Chatty holds keys in memory that the kernel itself
  can't read (see "Your keys" above). Where it has no such memory, it can.
- **Windows** writes `hiberfil.sys`, also with pages that are locked in RAM. Your keys are
  encrypted there between uses, but the Windows key for that is in the same file.
  Chatty locks first, but what it still holds then gets written, and so does
  what other programs hold, such as your terminal.

Encrypt your disk, with BitLocker or LUKS: that is what protects this file, and the swap
file too. Or turn hibernation off: on Windows with `powercfg /h off`, as an administrator.

## Erasing your key after a debugger

`chatty guard erase on` has Chatty erase your key, contacts and settings from the
disk when a debugger was attached to it. It is off by default, and signed with
your other settings. Chatty versions up to 0.6 can't open your contact list
while it is on.

- **Only a debugger counts,** attached to the part with your keys after you unlocked it. On
  another part it stops Chatty, but erases nothing: strangers speak to those. Not
  a tool's name, not a spy tool that merely runs, nor any other finding in the
  table above. Any program can take a name that sets off an alarm. If that erased
  your key, any program could destroy your identity.
- **Memory first, then the disk.** Chatty wipes its keys from memory and stops,
  as always. Another process, which the debugger isn't attached to, then counts
  down 60 seconds. Ctrl-C keeps your files. On Windows the countdown has a window
  of its own.
- **No terminal, no erase.** Where you couldn't stop it, it doesn't happen. (The window on Windows needs none, as the
  countdown brings its own.)
- **What it can't promise.** Whoever attached the debugger controls this
  computer: they can stop the countdown as you can, end Chatty before it notices,
  or have copied your key file already. It helps against someone who is careless,
  or slow. The limits of [erasing](using-chatty.md#what-erasing-cant-do) hold too.

A debugger you attach yourself sets it off too: use [a build for debugging](#debugging-chatty-on-purpose).

## What this can't stop

- **What you type and see.** A keylogger or a screen recorder needs nothing from
  Chatty's memory. Nor does a fake Chatty in place of the real one, which
  [locking the program](installing.md#locking-the-program) makes harder.
- **Renamed tools.** They get past the list of names. The other checks look at
  what such tools do.
- **Something quick.** Chatty checks every two seconds, so it may miss a tool
  that reads and leaves in between.
- **Something that was there first.** On Linux, if the program isn't
  [locked](installing.md#locking-the-program): in the first moments, before
  Chatty's starter closes itself, a program that runs as you can change what it
  does. Locked or not, a program that starts Chatty itself controls it until its
  first instruction and can hide that it did: only the kernel guard, which works
  from that instruction, refuses it. On Windows
  the real Chatty is never open, but its starter is for a moment, like any program. One
  that gets into the starter in that moment, or that starts Chatty itself, can still get
  into Chatty. If it keeps its access, Chatty notices as it starts to watch, and stops;
  one that is done and gone by then, or hides from the check, gets away with it. So this
  is a race at each start, no longer a way in for as long as Chatty is open.
- **An administrator.** On Windows they can read Chatty's memory. On Linux the
  kernel guard is in their way, but not if they load kernel code of their own,
  use kernel probes, or were profiling the whole computer before the guard was
  loaded. Secure Boot makes that harder.
- **A copy of all memory,** taken by a device or from a computer that was just
  switched off.

These layers raise the cost of an attack. They don't make it safe to use Chatty
on a computer with malware on it.

**False alarms** can happen too: with security software, screen overlays and
recorders that put code into every program, with Task Manager or Process Explorer
run as administrator, and with a debugger you left running for something else.
Antivirus services that only scan memory, as the system itself, don't set it off.

## Debugging Chatty on purpose

Build it for that, `cargo build --features debugging`, and set
`CHATTY_ALLOW_DEBUGGING=1`. It turns off the checks for debuggers, memory
tools, open memory, changed code and devices. The checks for injected code and
changed keys stay on. In any other build, as in every release, that variable does nothing.

## For maintainers

- **Testing the guard.** The `guard` job in `.github/workflows/tests.yml` tests
  it for real, in a virtual machine: `.github/guard-in-vm.sh`, which you can run
  too. `sudo cargo test guard` does the same on a kernel with BPF LSM; elsewhere
  that test skips itself. Where the kernel refuses such programs, `sudo bpf/check.sh` tests its decisions only.
- **The compiled guard is in the repository** (`src/guard/chatty_guard.bpf.o`),
  so building Chatty needs no clang. After a change to the C source, run
  `bpf/build.sh` with clang 18 and commit the result: CI rebuilds it with that
  version (`bpf/check-built.sh`) and fails if a single byte differs.
- **Its licence.** The kernel loads such programs only under a GPL-compatible
  licence, so `bpf/chatty_guard.bpf.c` and `bpf/check.c` are `GPL-2.0-only`.
  For the rest of Chatty all rights are reserved.
- **What a finding leads to** is decided in one place, `Finding::strength` in
  `integrity.rs`, and done in one place, `respond` in `integrity/respond.rs`.
  Whatever stops Chatty goes through `tamper` there. What may also erase the key
  from the disk is decided by `to_erase`, next to it: a debugger, and nothing else.
- **A known tool locks the window; Chatty 0.5 stopped for it.** It is known by a
  name, which proves little, and stopping cut your chat off each time someone used a
  debugger for something else. It can't read the keys between two checks unless it
  gets past layer 1, and what it needs for that (attaching, a handle, open memory)
  still stops Chatty. An administrator's tool may get past it unseen, as before.
- **`aya` stays at 0.14** (it loads the guard). From 0.15 on it needs Rust 1.98,
  and Chatty supports 1.89.

The report from when this was built, with more of the reasoning, is
[in the archive](archive/kernel-guard-and-memory-protection.md).
