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
| 2. Tampering noticed | in Chatty, always | debugger, patched code, injected code, changed key → wipe keys, exit 70 | `integrity.rs` |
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
`CHATTY_ALLOW_DEBUGGING=1` turns off the debugger and code checks, for
debugging on purpose; the other checks stay on.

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

## What was tested, and where

| Test | Where it ran | Result |
|---|---|---|
| `locked` tests: read back, 8 threads × 200 uses, changed key → exit 70, page unreadable between uses (SIGSEGV) | here (Linux) | pass |
| `integrity` tests, each in a child process: patched code → exit 70; anonymous executable memory → 70; changed key noticed by the watchdog alone → 70; traced from start (`PTRACE_TRACEME`, as `gdb chatty`) → 70; `CHATTY_ALLOW_DEBUGGING` honoured; no false alarm in a normal process for 3 s; `/proc/self/maps` and `TracerPid` parsing | here | pass |
| CLI: `chatty guard` status; install answered "no" changes nothing; as a non-root user, consent then `sudo -- <exe> guard remove --yes` (stand-in sudo; also run as `nobody` here); `LD_PRELOAD` named before unlocking, "n" keeps keys locked, "y" goes on | here | pass |
| Kernel guard, real enforcement (`guard::tests`): loads, enrols, a second process is protected; root's `/proc/<pid>/maps`, `/proc/<pid>/mem`, `process_vm_readv` and `PTRACE_SEIZE` refused; an unprotected `sleep` still readable; unloaded, all work again; pinned install, refusal log, reinstall, remove | **skipped here**: this sandbox's kernel refuses every LSM, fentry and fmod_ret program even to root (`EPERM`, no verifier log). Runs as root on any kernel with BPF LSM | not run |
| Kernel guard logic in this kernel (`sudo bpf/check.sh`): the same decision functions, run by a `tp_btf/sys_enter` program on real `ptrace`, `process_vm_readv` and `prctl` calls, record verdicts instead of enforcing: verifier accepts, CO-RE relocates, enrolment only inside the window, a new process of the same program protected from its first instruction, root's read and attach refused, self and unprotected processes allowed, refusals counted and attributed (16 checks) | here | pass |
| `cargo check` / `clippy -D warnings` for `x86_64-pc-windows-gnu`; `cargo check` for `x86_64-unknown-linux-musl` | here (cross) | pass |
| Windows at run time (DACL, mitigations, `VirtualProtect` pages, PE baseline, no false alarms) | GitHub Actions' Windows job | not run yet |
| Full suite: 157 library tests and 73 integration tests | here | pass |

**Still to verify:**

- **A real load of the LSM guard:** run `sudo cargo test guard` on a Linux machine where `/sys/kernel/security/lsm` lists `bpf` (for example Fedora, Arch, or Ubuntu booted with `lsm=...,bpf`).
- **Windows:** watch the first CI run.

## Limits (also in the README)

- **Keyloggers, screen readers, a replaced binary:** none of this stops them. The guard protects the process, not what you type or see, and it trusts whichever file it enrolled.
- **Root can still switch the guard off:** by unpinning it or `bpftool link detach`, or by loading its own kernel code (a module, or eBPF tracing with `bpf_probe_read_user`). The guard records what it refused, not its own removal.

  The next step would be **guard self-protection**: refuse `unlink` in its pin directory and `BPF_LINK_DETACH` of its links, except from an enrolled Chatty. It is left out on purpose: a stale binary could then be locked out of removing it until a reboot.
- **The watchdog runs inside Chatty:** an attacker who controls the process could stop it before its next look. It raises the cost and catches automated or clumsy tampering; the kernel guard prevents the access in the first place.
- **Windows gaps:** an administrator with `SeDebugPrivilege` bypasses the access list. Thread objects keep default access lists, so `SetThreadContext` from the same user is not closed off. A signed kernel driver would be needed for more.
- **macOS:** only guarded memory and the key-tag checks apply.
- **Hosts the guard can't load on:** kernels without BPF LSM report "not available" and say how to enable it. Kernels that refuse LSM programs to root (some sandboxes, like this one) say so plainly.

## Decisions for the maintainer

- **Licence of `bpf/chatty_guard.bpf.c` and `bpf/check.c`:** the kernel loads LSM programs only under a GPL-compatible licence string. These two files are marked `GPL-2.0-only OR MIT` (`"Dual MIT/GPL"`); the rest of Chatty stays Apache-2.0. If you prefer another GPL-compatible dual licence, change the SPDX line and the `LICENSE` string together.
- **The compiled object is committed** (`src/guard/chatty_guard.bpf.o`, 12 KiB), so building Chatty needs no clang. Rebuild it with `bpf/build.sh` after changing the C source.
- **New dependency:** `aya` 0.14, Linux only, pure Rust. 0.15 and later need Rust 1.98, above the project's 1.89 minimum.
