# Kernel guard (ring 0) and memory-tampering protection

What was added, how each piece works, what was tested and where, and what it
still cannot do. The user-facing summary is in the README's threat model,
under "Secrets in memory".

## The problem

Chatty's keys are in its memory while it runs. Before this change, the only
protection was `hardening.rs`: no core dumps and, on Linux,
`PR_SET_DUMPABLE=0`, which stops other programs *of the same user* from
attaching a debugger. Three gaps remained:

1. **An administrator (root)** could read or change Chatty's memory at will.
2. **Nothing noticed tampering.** Code patched in memory, injected
   shellcode, an attached debugger or a changed key went unseen.
3. **Windows had nothing:** any program of the same user could read Chatty's memory.

## Three layers

| Layer | Runs | Stops or notices | Files |
|---|---|---|---|
| 1. Out of reach | in Chatty, always | other programs of yours reading memory; keys in swap, dumps, children; stray reads | `hardening.rs`, `locked.rs` |
| 2. Tampering noticed | in Chatty, always | debugger, patched code, injected code, changed key; known memory tools running; other processes holding Chatty's memory → wipe keys, exit 70 | `integrity.rs`, `winapi.rs` |
| 3. Kernel guard | in the kernel (ring 0), opt-in, Linux | any other process, root included, debugging or reading/writing Chatty's memory | `bpf/chatty_guard.bpf.c`, `guard.rs` |

### 1. Guarded memory (`locked.rs`)

The identity key's 32-byte seed sits in a `Locked<32>`, the same idea as libsodium's `sodium_malloc`:

- one page of its own, between two inaccessible **guard pages** (an overrun crashes instead of leaking);
- **locked in RAM** (`mlock` / `VirtualLock`), so never swapped;
- on Linux, `MADV_DONTDUMP` (not in dumps) and `MADV_WIPEONFORK` (zeros in any child process);
- **inaccessible (`PROT_NONE`) except while in use**: `with()` opens it for reading, under a lock, for the moment of signing;
- **an integrity tag**: an HMAC-SHA-256 of the secret under a random key on the same page, checked on every use and by the watchdog. A mismatch means the key was changed behind Chatty's back, so Chatty wipes its keys and stops.

`Identity` now rebuilds the `SigningKey` from the seed for each signature and
drops it at once (the drop zeroizes it). Chatty signs only a few times a
session (relay login, handshakes, store updates), so the cost is negligible.

On Windows the same is done with `VirtualAlloc`/`VirtualProtect`/`VirtualLock`.
On other systems it falls back to the heap, keeping the tag and the wiping.

### 2. The tamper watchdog (`integrity.rs`)

`harden_process()` now runs once per process. It opens `/proc/self/mem`
(Linux; once the process is non-dumpable, that file is closed to it), applies
the OS hardening, and then takes a baseline: a SHA-256 of every file-backed
executable region (Chatty and its libraries; on Windows, the PE image's
executable sections). It checks once at once, then every 2 s in a thread:

- **a debugger:** `TracerPid` (Linux); `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` (Windows);
- **code changes:** each baseline region re-hashed (inline hooks, patched checks, breakpoints);
- **foreign code (Linux):** executable memory that no file backs, `memfd` code, code from deleted files, libraries from outside the system's library directories (glibc's late NSS modules are allowed), and kernel uprobes;
- **the key tags** (above).

On any finding, `tamper()` wipes every `Locked` secret (without taking
locks, since the thread that found it may hold one), gives the terminal back
if the full-screen app holds it, says what was seen, and exits with status 70.
`CHATTY_ALLOW_DEBUGGING=1` turns off the debugger, known-tool, open-memory
and code-change checks, for debugging on purpose; the injected-code and key
checks stay on. Five more checks were added later without any driver; they
are described in "Driverless interference checks" below.

Before the passphrase is asked for, `startup_risks()` names code preloaded
into Chatty (`LD_PRELOAD`, `LD_AUDIT`, `/etc/ld.so.preload`; `DYLD_*` on
macOS), and the CLI asks "Unlock your keys anyway?". The answer defaults to no.

**Windows hardening** (`hardening.rs`):

- **Process access list (DACL):** "Everyone" and "Owner Rights" may only synchronize, query limited information and terminate; SYSTEM keeps full access. KeePassXC uses the same technique. Owner Rights stops the owner from simply rewriting the list.
- **Mitigation policies:**
  - Arbitrary Code Guard (no code generated at run time);
  - extension points disabled (no AppInit or hook DLLs);
  - image-load policy (no DLLs from network shares or low-integrity files; System32 first).

### 3. The kernel guard (`bpf/chatty_guard.bpf.c`, `guard.rs`)

Vanguard-style protection, built differently. A kernel module is the
Vanguard way, but a bug in one can take down the machine, and modules are
often refused anyway (Secure Boot, lockdown, `nomodule`). The guard is
instead an **eBPF LSM program**: it runs in ring 0, and the kernel's verifier
proves it terminates and touches only memory it was given before it runs.

What it hooks:

- **`ptrace_access_check`:** every route to another process's memory asks this one hook: `ptrace` attach, `/proc/<pid>/mem`, `process_vm_readv`/`writev`, `pidfd_getfd`, perf, and `/proc/<pid>/maps` and `environ`. If the target runs an enrolled executable and the caller is not the same process, the answer is `-EPERM`, **for root too**.
- **`ptrace_traceme`:** a Chatty process may not ask its parent to trace it.
- **`task_prctl`:** two private operations.
  - "am I protected?": any process may ask, and gets an answer without privileges;
  - "enrol my executable": only the loader may use it, and only inside a window it opens as root.

  Every other `prctl` passes through untouched.

How a process counts as protected:

- **By executable identity:** the guard matches the device and inode of the target's `mm->exe_file`, *as the kernel sees them*, which overlayfs and the like would otherwise confuse. Chatty enrols itself through the `prctl` operation, so the guard records its own view.
- **From the first instruction:** every Chatty process is covered from start-up, with no registration and no race.
- **Records:** each refusal is counted and logged in a 32-slot ring (time, who, whom, what). `chatty guard status` shows the log as root.

**Consent and privileges.**

- **Consent first:** `chatty guard install` explains what the guard does and asks (default no).
- **Elevation through `sudo`:** as an ordinary user, Chatty runs `sudo -- <this chatty> guard install --yes` (or `pkexec`). sudo asks for the password, so Chatty never sees it.
- **Lifetime:** it is pinned under `/sys/fs/bpf/chatty-guard`, changes no files, and is gone at reboot or with `chatty guard remove`.
- **`--boot`:** installs a systemd unit. It is **refused unless the binary and every directory above it are owned by root and not writable by group or others**. Otherwise malware running as you could replace the binary and get root at the next boot.
- **Reinstalling** (after an upgrade) attaches the new guard before detaching the old one, so protection never lapses. It also keeps protecting older Chatty processes that are still running the old file.

## Driverless interference checks

### Why without a driver

On Windows, protection at the level of Vanguard needs a kernel driver, and
Windows loads only drivers signed through Microsoft's hardware program (an EV
code-signing certificate, a registered company, and attestation or WHQL
signing). Chatty has none of these. Loading an unsigned driver anyway, by
abusing a signed but vulnerable driver ("bring your own vulnerable driver") or
by turning off driver signature enforcement, was considered and **refused**:
it would open the very hole Chatty means to close, on every machine it runs
on. Test signing stays possible for a developer's own machine, but is not
something to ship.

So the question became: what can a user-mode program see of memory tools and
memory manipulation, on its own? Five checks, all in `integrity.rs` (Windows
system calls in `winapi.rs`), run by the same watchdog every 2 seconds and
once before the passphrase is asked for.

### The five checks

1. **Known interference programs, both systems.** `KNOWN_TOOLS` lists tools
   made to read, change or inject into other programs' memory (Cheat Engine,
   x64dbg/x32dbg, OllyDbg, WinDbg, IDA, ReClass, System Informer / Process
   Hacker, HxD, ArtMoney, Extreme Injector, Xenos, Scylla, Frida, GDB, LLDB,
   strace, ltrace, scanmem / GameConqueror, PINCE, radare2, edb), by program
   file name without `.exe`, compared whole and case-insensitively (`gdbus`
   is not `gdb`). Every process on the computer is listed (Linux: `comm` and
   the name of `/proc/<pid>/exe`; Windows: a Toolhelp process snapshot), not
   only those touching Chatty. `CHATTY_EXTRA_KNOWN_TOOLS=a,b` adds names; it
   cannot remove any.
2. **Processes holding Chatty's memory open, Linux.** Every
   `/proc/<pid>/fd/*` Chatty may read (its user's processes, or all as root)
   is resolved; a link to `/proc/<chatty>/mem` or
   `/proc/<chatty>/task/<tid>/mem` from another process is a finding. This
   catches a reader that opened the file (as root, or as a parent before
   hardening) and keeps it open to read at leisure.
3. **Handles to Chatty with memory access, Windows.** The system handle table
   (`NtQuerySystemInformation`, class 64) is read, and every handle to a
   process with `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`
   `PROCESS_CREATE_THREAD` or `PROCESS_DUP_HANDLE` (which yields the others) is matched to Chatty: by its kernel object
   address where Windows shows it, and otherwise (Windows 11 24H2 hides those
   addresses from non-administrators) by duplicating the handle with
   `PROCESS_QUERY_LIMITED_INFORMATION` only and asking `GetProcessId`. Only
   processes running as the same user are judged; holders present when the
   watch began (the parent that started Chatty, say) are remembered and
   allowed, new ones are findings.
4. **Injected code, Windows** (Linux already had its version):
   - executable memory no image backs (`VirtualQuery`: committed, executable,
     `MEM_PRIVATE` or `MEM_MAPPED`); after hardening, Arbitrary Code Guard
     forbids Chatty itself to make any, so any found was put there;
   - threads whose start address (`NtQueryInformationThread`, class 9) lies
     outside every loaded module, as `CreateRemoteThread` shellcode does;
   - modules loaded after the watch began from outside the Windows folder and
     Chatty's own folder.
5. **Hooked system libraries, both systems.** The baseline now hashes the
   executable sections of *every* loaded module, system DLLs included
   (`ntdll`, `kernel32`, ...), read with `ReadProcessMemory` on Chatty itself
   so an unreadable page fails the read instead of crashing. On Linux each
   region is also compared, at start, with the file it came from on disk
   (`matches_file`, reading the file at the mapping's offset), so a hook put
   in *before* the watch began, by a preloaded library's constructor for
   example, is caught too ("already before Chatty started watching").

### Policy: wipe and exit

The maintainer chose the strict policy: any known tool running anywhere on
the computer, even one that never touches Chatty, counts as tampering. Chatty
wipes its keys and exits with status 70, the same as for the other findings.
The alternative, warning only unless the tool actually opened Chatty, was
rejected as letting a tool read the keys between two checks. The cost is that
someone using x64dbg on another program cannot run Chatty at the same time;
`CHATTY_ALLOW_DEBUGGING=1` is the way out on purpose.

### Tests

Each in a child process, so a finding ends only that child:

- the tool list recognises program files by name and path, on both systems'
  path styles, and `CHATTY_EXTRA_KNOWN_TOOLS` adds names;
- a copy of the test program running under a unique name listed in
  `CHATTY_EXTRA_KNOWN_TOOLS` stops a hardened child with status 70 (all systems);
- Linux: a parent holding the child's `/proc/<pid>/mem` open stops it; code
  patched before hardening is caught by the comparison with the file on disk;
- Windows: the handle the test process holds on its child is found and its
  holder named; executable memory allocated before hardening stops the child;
  module and code-region hashing see a change.

### Limits

- **Renamed tools** get past the name list. The other checks look for what
  such tools do (handles, open memory, injected code, hooks) rather than what
  they are called.
- **An administrator (root) can blind every check here**: they run as the
  user, inside Chatty. Hiding a process, closing a handle before the next
  look, or patching the watchdog first all work for someone with more
  privileges. On Linux the kernel guard covers this; on Windows nothing does
  without a signed driver.
- **False alarms:** security software, screen overlays and recorders that
  inject into every process, debuggers left running, Task Manager or Process
  Explorer run as administrator by the same user (they open processes with
  memory access), or Windows hotpatching a system DLL while Chatty runs, can
  stop Chatty. Holders from other users
  (services, antivirus running as SYSTEM) are not judged, which keeps
  antivirus scans from stopping it but also leaves those out.
- **Between checks:** a tool that attaches, reads and leaves within two
  seconds may not be seen; on Windows the access list (layer 1) is what stops
  it opening Chatty in the first place.

## Devices, and more keys in guarded memory

Added 2026-12-21, without a driver, after the request to go further in the
direction of Riot Vanguard.

- **More in guarded memory.** Before, only the identity key was. Now each
  session's two chain keys and the key that seals `store.json` are too. Message
  keys still pass through ordinary memory for one message, and chain keys
  derived ahead for skipped messages stay on the heap (normally none).
- **`memfd_secret` (Linux 5.14+).** The secret's page is removed from the
  kernel's direct map; `ptrace` and `/proc/<pid>/mem` are refused it, tested
  here. Where the kernel does not offer it, the page is an ordinary locked one.
  Side effect: no hibernation while such a page exists.
- **`CryptProtectMemory` (Windows).** The page is encrypted between uses. A
  copy of Chatty's own memory then holds ciphertext; someone who can copy all
  of RAM can still find the kernel's key, with more work.
- **Crash reports (Windows).** Asked to leave out the heap.
- **`hardware.rs`.** See the module's text for what is noticed and what stops
  Chatty. It has a permission of its own because the first run only asked about
  programs. A device that comes back after being unplugged is not news.

## Threads, DLLs and a guard that stays

- **Threads (Windows).** Each thread gets the process's narrow access list, at
  the start and every two seconds for new ones, which closes the
  `SetThreadContext` gap named under Limits. An administrator with
  `SeDebugPrivilege` still gets past it.
- **DLLs (Windows).** `ProcessSignaturePolicy` with `MicrosoftSignedOnly`: a
  local rule, no service is contacted. DLLs loaded before it was set stay.
  Third-party network add-ons that load a DLL into every program do not load.
- **Guard self-protection (Linux).** The guard's maps are frozen after
  enrolment, so system calls cannot change them, root's included. Its
  attachments are shown, openable by anyone, under `/run/chatty-guard`, and
  every Chatty opens them as it starts: the guard then stays loaded until that
  Chatty exits, whoever unpins it. This replaces the idea under Limits of
  refusing `unlink`, and cannot lock anyone out: nothing refuses the removal.
- **The guard was run for real at last** (2026-12-21), on Ubuntu's 6.17 kernel
  in a virtual machine with `lsm=lockdown,capability,yama,bpf`, also with
  lockdown at `integrity` and `confidentiality`. Its test had a bug that made
  it hang wherever the guard can load, so it had never passed anywhere. One
  finding: on newer kernels an administrator can still see *which* addresses
  Chatty uses (`/proc/<pid>/maps`, and `environ`), because the kernel lets
  `CAP_PERFMON` do that without asking LSMs. Reading what is there is refused.
- Lockdown matters: without it, or signed modules, root can load a kernel
  module that reads anything.

### Compared with Vanguard

What Vanguard does that this does not: it starts with Windows, in the kernel,
and can refuse to go on before anything else runs. Chatty sees what the system
lists, while it is open. The IDs of a DMA board are easily changed, so the list
of known boards catches only undisguised ones.

## What was tested, and where

| Test | Where it ran | Result |
|---|---|---|
| `locked` tests: read back, 8 threads × 200 uses, changed key → exit 70, page unreadable between uses (SIGSEGV) | here (Linux) | pass |
| `integrity` tests, each in a child process: patched code → exit 70; anonymous executable memory → 70; changed key noticed by the watchdog alone → 70; traced from start (`PTRACE_TRACEME`, as `gdb chatty`) → 70; `CHATTY_ALLOW_DEBUGGING` honoured; no false alarm in a normal process for 3 s; `/proc/self/maps` and `TracerPid` parsing | here | pass |
| CLI: `chatty guard` status; install answered "no" changes nothing; as a non-root user, consent then `sudo -- <exe> guard remove --yes` (stand-in sudo; also run as `nobody` here); `LD_PRELOAD` named before unlocking, "n" keeps keys locked, "y" goes on | here | pass |
| Kernel guard, real enforcement (`guard::tests`): loads, enrols, a second process is protected; root's `/proc/<pid>/maps`, `/proc/<pid>/mem`, `process_vm_readv` and `PTRACE_SEIZE` refused; an unprotected `sleep` still readable; unloaded, all work again; pinned install, refusal log, reinstall, remove | Ubuntu's 6.17 kernel in a virtual machine, 2026-12-21 (this sandbox's own kernel refuses every LSM program). `/proc/<pid>/maps` is readable there, see "Threads, DLLs and a guard that stays" | pass |
| Kernel guard logic in this kernel (`sudo bpf/check.sh`): the same decision functions, run by a `tp_btf/sys_enter` program on real `ptrace`, `process_vm_readv` and `prctl` calls, record verdicts instead of enforcing: verifier accepts, CO-RE relocates, enrolment only inside the window, a new process of the same program protected from its first instruction, root's read and attach refused, self and unprotected processes allowed, refusals counted and attributed (16 checks) | here | pass |
| Driverless checks: known tool by name (unit) and a running stand-in tool → 70; Linux `/proc/<pid>/mem` held by the parent → 70; code patched before the watch → 70; Windows handle holder found, unbacked executable memory → 70, hashing sees a change | here (Linux and shared tests); Windows tests run first in GitHub Actions' Windows job | pass here; Windows: CI |
| `cargo check` / `clippy -D warnings` for `x86_64-pc-windows-gnu`; `cargo check` for `x86_64-unknown-linux-musl` | here (cross) | pass |
| Windows at run time (DACL, mitigations, `VirtualProtect` pages, PE baseline, no false alarms) | GitHub Actions' Windows job | not run yet |
| Full suite: 162 library tests and 73 integration tests, debug and release | here | pass |

**Still to verify:**

- **Windows:** watch the first CI run.

## Limits (also in the README)

- **Keyloggers, screen readers, a replaced binary:** none of this stops them. The guard protects the process, not what you type or see, and it trusts whichever file it enrolled.
- **Root can still switch the guard off:** by unpinning it or `bpftool link detach`, or by loading its own kernel code (a module, or eBPF tracing with `bpf_probe_read_user`). The guard records what it refused, not its own removal.

  Unpinning it does not take it from a Chatty that is already open (see "Threads, DLLs and a guard that stays").
- **The watchdog runs inside Chatty:** an attacker who controls the process could stop it before its next look. It raises the cost and catches automated or clumsy tampering; the kernel guard prevents the access in the first place.
- **Known-tool and handle checks:** renamed tools escape the list; root or an administrator can hide from every user-mode check; security software and overlays can raise false alarms (see "Driverless interference checks").
- **Windows gaps:** an administrator with `SeDebugPrivilege` bypasses the access list. New threads keep the default access list for up to two seconds. A signed kernel driver would be needed for more.
- **macOS:** only guarded memory and the key-tag checks apply.
- **Hosts the guard can't load on:** kernels without BPF LSM report "not available" and say how to enable it. Kernels that refuse LSM programs to root (some sandboxes, like this one) say so plainly.

## Decisions for the maintainer

- **Licence of `bpf/chatty_guard.bpf.c` and `bpf/check.c`:** the kernel loads LSM programs only under a GPL-compatible licence string. These two files are marked `GPL-2.0-only OR MIT` (`"Dual MIT/GPL"`); the rest of Chatty stays Apache-2.0. If you prefer another GPL-compatible dual licence, change the SPDX line and the `LICENSE` string together.
- **The compiled object is committed** (`src/guard/chatty_guard.bpf.o`, 12 KiB), so building Chatty needs no clang. Rebuild it with `bpf/build.sh` after changing the C source.
- **Known tools stop Chatty even when they leave it alone** ("wipe and exit", chosen over warning only). Revisit if users report false alarms; `KNOWN_TOOLS` in `integrity.rs` is the list.
- **New dependency:** `aya` 0.14, Linux only, pure Rust. 0.15 and later need Rust 1.98, above the project's 1.89 minimum.
