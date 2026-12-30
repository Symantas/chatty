# Working on Chatty

```sh
cargo test                       # all tests
cargo clippy --all-targets       # lints
cargo fmt                        # formatting
cargo build --release --locked   # target/release/chatty
sudo cargo test guard            # the kernel guard, for real (root and BPF LSM)
bpf/build.sh                     # rebuild the guard after editing bpf/chatty_guard.bpf.c (clang 18)
bpf/check-built.sh               # check that the compiled guard is what its source builds
sudo bpf/check.sh                # test the guard's logic where LSM programs are refused
```

To measure file speed through a real inbox:

```sh
CHATTY_BENCH_MB=25 CHATTY_BENCH_RTT_MS=50 cargo test --release --test throughput -- --ignored --nocapture
```

To measure what an open chat that nobody writes in costs (Linux), with nothing else running:

```sh
cargo test --release --test idle -- --ignored --nocapture
```

What each step of the watchdog's look costs on Windows:

```sh
cargo test --release --lib what_each_step_of_a_look_costs -- --ignored --nocapture
```

## Checks and releases

CI (`.github/workflows/tests.yml`) runs the tests once on Linux and once on
Windows for each change. It also checks lints, formatting and that Rust 1.89,
the oldest supported, can build it, and runs both installers. It tests the
kernel guard for real in a virtual machine, and rebuilds its compiled file to
compare it with the one in the repository. What takes long runs once a week, or
by hand from the Actions page: the tests of the release build, with Rust 1.89
and on ARM too, the proofs of `formal/`, and the audit of the dependencies.

To release, bump `version` in `Cargo.toml` and merge to `main`.
`release.yml` then builds Linux (x86-64, ARM64) and Windows
binaries, tags the version, and publishes them with the installers and their
`SHA256SUMS`.

Building runs code of every dependency, so those jobs can't publish anything.
A separate job does, and it runs none of that code. It also has GitHub attest
which workflow made each file. Keep the two apart when you change
`release.yml`. The Rust version in `build.yml` is fixed: raise it by hand.

`secret-input/` is a library that others could use as well. It has a version of
its own, and nothing publishes it: not `release.yml`, and `publish = false` in its
`Cargo.toml` refuses it by hand. CI checks that it packs and builds without Chatty.

`.github/test-installers.sh` and `test-installers.ps1` test what the
installers refuse.

## The formal model

`formal/` holds models of the login and the handshake, which
[ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) proves against an
attacker who controls everything in between. `formal/run.sh` proves them in a
few minutes, and checks that versions weakened on purpose fail. CI runs it once a week.
If you change what the login or the handshake sends, signs or derives keys
from, change the model with it: nothing checks that the two agree.
[formal/README.md](../formal/README.md) says what is proved, and what isn't.

## Rules of the code

- **`unsafe` is off**, except where the code says `#[allow(unsafe_code)]`:
  for system calls, guarded memory and the allocator that wipes what it
  frees. Say in a comment why each block is sound.
- **A panic ends the program** in release builds, and so does an integer
  overflow. So code that reads outside input must return an error instead.
  `tests/fuzz.rs` feeds damaged input to the parsers of what others send: add
  yours there. `CHATTY_FUZZ_ROUNDS=300000` makes it run longer.
- **Rust 1.89 must be able to build it** (`rust-version` in `Cargo.toml`),
  without nightly features.
- **What also runs on Windows starts programs with `hardening::spawn`,** not with
  `Command`'s own `spawn`, `status` or `output`. There, what Chatty makes is closed from birth, and
  that would include the new program's own token: it couldn't even ask who runs it.
- **Tests never touch your keyring.** One that starts the real program sets
  `CHATTY_NO_KEYRING=1` for it. CI sets it for all of them.

- **A part's limits are lists** (`src/sandbox/linux/calls.rs`, and `files.rs` beside it). If a change of yours needs a new
  system call, Chatty ends with "asked the system for something that it never needs (system call 41)". Think first whether that part should do this
  at all, or have the launcher do it. The tests in `src/sandbox/linux/tests.rs` try what must stay refused.

## Looking at the window

Its pages are drawn without Windows, so you can look at them anywhere:

```sh
mkdir /tmp/pages
PICTURES=/tmp/pages CHATTY_PICTURES=/tmp/pages cargo test --lib -- app::own welcome:: --ignored
```

## The attacks

`tests/attacks_*.rs` attack a Chatty that the test starts itself, as another
program of yours would (the ones on a locked chat: as an administrator). Each
prints what it got. One that still works is marked
with the phase of the hardening work that is to close it:

```rust
open_until("phase 2", the_attack()); // passes while the attack gets in
closed(the_attack());                // passes while the attack is refused
```

Close a weakness, and its test fails until you change the mark. It then
stays closed. To see what gets in today:

```sh
cargo test --test 'attacks_*' -- --nocapture | grep '^attack: '
```

| Attack | Linux | Windows |
|---|---|---|
| open Chatty's memory once it runs | refused | refused |
| open it as Chatty starts, and read what comes later | refused, once its program is locked (not to one that starts Chatty itself) | refused |
| run code inside Chatty from such an opening | not tried | refused |
| have it run without a sandbox | refused | not tried |
| have it start without its starter, with a planted variable | no such variable | refused |
| find a draft, or a message that came since, in a locked Chatty | refused | not tried |
| read the terminal | gets in: phase 5 (a message) | gets in with `--terminal`: phase 5 (a friend's name) |
| take a picture of the terminal | not tried | gets in with `--terminal`: phase 5 (a friend's name) |
| from inside the part with your keys, have any file of yours opened to be sent | gets in: phase 5 | refused with the window, gets in with `--terminal` |
| from there, read the clipboard without a paste | gets in: phase 5 | refused with the window, gets in with `--terminal` |
| from there, read another profile's files | refused | gets in, until Windows can keep a part from files |
| switch protections off with `CHATTY_` variables | refused, or named | refused, or named (two of them tried) |
| have it start next to a program that looks into others, with a planted `not-watching` file | you are asked first | you are asked first |

Without a test yet:

- That no identity key is in a running chat, with a look at its memory from outside. Tests from inside check that a chat
  starts only once the key is wiped, and that a handshake leaves none of its secrets on the stack.
- A helper key stolen from memory works for the rest of its day. That is [by design](how-it-works.md#the-helper-key);
  the [model](../formal/README.md) shows what it gives and what it doesn't.
- What the timing of messages tells the network (phase 6), and that malware can
  copy the identity key as you unlock it (phase 7), need the design of those phases first.
- On Windows, a program that gets into Chatty's starter in the moment it is open:
  [memory-protection.md](memory-protection.md#what-this-cant-stop) says what that means.
- On Windows nothing chats in these tests. (Two friends chat with all parts of Chatty and their limits in
  `chat_windows.rs`, which is its own stand-in for Tor.)

An attack that can't be tried says `SKIPPED` and why. With
`CHATTY_ATTACKS_REQUIRED=1`, as in CI, it fails instead (but for the picture,
where Windows has no desktop). On Linux they need `tmux`, `cc`, `sudo` without a
passphrase (or root, and `setpriv`), and
`kernel.yama.ptrace_scope=0`: otherwise the system refuses them, not Chatty.

Found a new way in? Report it as [SECURITY.md](../SECURITY.md) says, and add
its test with the fix, not before.

## What's in each file

| File | What's in it |
|---|---|
| `src/crypto.rs` | identities, handshake, ratcheting sessions, the key file |
| `src/protocol.rs`, `src/json.rs` | message types and strict JSON |
| `src/keystore.rs` | contacts, groups and inboxes on disk, signed; rollback protection |
| `src/secret_service.rs` | the keyring of a Linux desktop, asked over D-Bus |
| `src/vault.rs` | the secret in the keyring that ties your key to this computer; recovery codes |
| `src/server.rs`, `src/logging.rs` | the server in an inbox (called a relay in the code), and its log |
| `src/client.rs` | login, sessions, re-keying, delivery tracking |
| `src/tor.rs`, `src/tor_auth.rs`, `src/tor_bundle.rs`, `src/mesh.rs` | Tor and onion services, who can find yours, getting Tor, linking up with friends |
| `src/sealed.rs` | running Tor and lyrebird from a copy in memory that nobody can read (Linux) |
| `src/sandbox.rs`, `src/sandbox/` | what each process of a chat may still ask of the system; memory that never becomes code |
| `src/bridges.rs` | bridges, for where Tor is blocked |
| `src/group_check.rs` | whether everyone in a group got the same message |
| `src/profiles.rs`, `src/cli/profiles.rs` | separate profiles: where they are, and that they share nothing |
| `src/chats.rs`, `src/files.rs`, `src/clean.rs` | conversations, file transfer, safe file names, photos without metadata |
| `src/invite.rs`, `src/tls.rs`, `src/download.rs` | invite codes, certificates, downloads |
| `src/cli.rs`, `src/cli/args.rs`, `src/cli/ask.rs` | the `chatty` command: where it starts, its options, questions and passphrases |
| `src/cli/setup.rs`, `src/cli/account.rs`, `src/cli/contacts.rs` | setting up, unlocking, contacts and invites |
| `src/cli/vault.rs` | changing the passphrase, and recovery codes |
| `src/wipe.rs`, `src/cli/wipe.rs` | erasing Chatty so that a power cut can't leave it half done (a new file of Chatty's needs its name there); `chatty wipe`, the panic key, the countdown after a debugger |
| `src/cli/run.rs`, `src/cli/shell.rs` | a chat from connecting to leaving; what you type in it |
| `src/cli/inbox.rs`, `src/cli/onion.rs`, `src/cli/bridges.rs` | your inbox while you chat; the `direct` and `bridges` commands |
| `src/cli/protect.rs` | the one page that turns protection on, `chatty guard on` and `off` |
| `src/layers.rs` | every protection, and whether it is on: the line in the chat and `chatty guard` |
| `src/cli/administrator.rs` | `chatty guard`, and all that asks for administrator rights |
| `src/app.rs`, `src/screen.rs` | the chat window, the simple screens |
| `src/app/private.rs` | covering and locking the chat window, forgetting what was read |
| `src/clipboard.rs` | copying invite codes, and taking them off the clipboard again |
| `src/welcome.rs`, `src/install.rs` | the first run and unlocking, Chatty installing itself |
| `src/lockdown.rs`, `src/lockdown/sums.rs`, `build.rs` | the program where only an administrator can change it, or (on Linux) read it; how and when Windows loads its DLLs |
| `src/words.rs`, `src/words.txt` | random names and passphrases, and how strong a passphrase is |
| `src/look.rs`, `src/rings.rs` | colours and drawing, the rings of light |
| `secret-input/` | reading keys, pastes and lines, without keeping a copy: a package of its own that knows nothing of Chatty |
| `src/window.rs`, `src/motion.rs` | the full-screen window and the mouse, and how things glide |
| `src/surface.rs`, `src/surface/` | Chatty's own window: the shapes it is drawn from, drawing them, what the window part decides itself (`desk.rs`), and Windows' side of it |
| `src/ui.rs`, `src/ui/` | buttons, fields and layout for that window |
| `src/app/own.rs`, `src/app/own/`, `src/app/acts.rs`, `src/cli/act.rs` | the chat and the pages in that window, and what their buttons ask of the chat |
| `src/welcome/own.rs` | that window's pages before the chat: the first start, unlocking, a recovery code |
| `src/console.rs`, `assets/chatty.manifest` | no console on Windows for a Chatty opened from the menu, and a message box for what goes wrong before it has a window |
| `src/starter.rs` | the small process that creates the real Chatty, which is closed from its first instruction (Windows, Linux) |
| `src/sandbox/windows.rs` | the limits of each of Chatty's processes on Windows, and the pipes between them |
| `src/parts.rs`, `src/parts/` | the processes of a chat: the one that speaks to the network has no keys, and the messages between them (Linux, Windows) |
| `src/triggers.rs`, `src/triggers/` | what locks the window besides you: sleep, your desktop's lock, another user in front, the clock |
| `src/hardening.rs`, `src/alloc.rs`, `src/locked.rs` | process hardening, wiping allocator, guarded key memory |
| `src/integrity.rs`, `src/integrity/`, `src/hardware.rs`, `src/guard.rs`, `bpf/` | tamper watchdog, the note it leaves for the next start, spying devices, kernel guard |
| `src/winapi.rs` | the Windows system calls that these two rows and the key store need |

`tests/` holds the integration tests: the program run for real (`cli.rs`),
every place that opens a connection (`only_tor.rs`), clients against real and malicious relays (`client.rs`), an inbox's limits
(`server.rs`), friends linked over Tor (`mesh.rs`), appearing offline (`offline.rs`), separate profiles (`profiles.rs`), Tor (`tor.rs`), damaged input
(`fuzz.rs`), homes that earlier releases made (`upgrade.rs`; `upgrade/make.sh` makes them anew), file speed (`throughput.rs`), the processes of a chat (`parts.rs`), the window's process on Windows (`window_windows.rs`), that it opens without a console (`console_windows.rs`), and attacks (`attacks_*.rs`, see above). Those that need a real Tor skip
themselves where no recent `tor` is installed; with `CI=1` they get Chatty's
own from torproject.org.

The kernel guard's C source, `bpf/chatty_guard.bpf.c`, is compiled ahead of
time into `src/guard/chatty_guard.bpf.o`, so building Chatty needs no clang.
The kernel loads such programs only under a GPL-compatible licence: that file
and `bpf/check.c` are `GPL-2.0-only`. `secret-input/` is
open source, under MIT or Apache 2.0. For the rest of Chatty all rights are reserved (`LICENSE`).
