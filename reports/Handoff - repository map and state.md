# Handoff: Chatty, where things stand and what each file does

Chatty is an end-to-end encrypted command-line messenger for a small circle of friends, written in Rust (0.2; 0.1 was Python). Friends chat through a relay that one of them runs. The relay passes along sealed messages and never sees what they say.

## Where things stand

- **`main` is at `faa27c9`**, the merge of PR #10 (the security fixes). Every finding from the Rust port review is fixed or mitigated; see `reports/Rust port security fixes.md`.
- **Tests:** 209, all passing on Linux in debug and release builds (`cargo test --locked`, `cargo test --locked --release`). `cargo clippy --locked --all-targets -- -D warnings` and `cargo fmt --check` are clean. `cargo audit` finds no vulnerabilities, but flags 4 crates as unmaintained.
- **CI has not run on these changes.** GitHub refuses to start any job until the account's Actions billing or spending limit is fixed (Settings → Billing & plans). The first run will also confirm the `actions/checkout` commit pin, which was set from memory.
- **Not tested on Windows or macOS** since the fixes. CI covers Windows once it runs.

### Open items, most important first

1. **Handshake requests carry no date.** Replays are refused while a chat runs, but after a restart a malicious relay can replay each old request once. Closing this needs a timestamp or nonce inside the signed request: a protocol change that breaks compatibility with 0.2 clients, so it is the owner's decision.
2. **Unmaintained dependencies** (informational): `zvariant`, `zvariant_derive` and `zbus_names` (through `keyring` 3) and `chrono`. Moving to `keyring` 4 (a rewrite) must keep the keyring entry names existing installs use.
3. **Remaining design limits**, from `reports/Chatty remaining security gaps.md`: the relay learns who talks to whom and when; malware running as the user defeats any client.

### Working on it

```bash
cargo build --release --locked
```

```bash
cargo test --locked
```

```bash
CHATTY_FUZZ_ROUNDS=300000 cargo test --locked --release --test fuzz
```

- **Tests use no OS keyring.** CI sets `CHATTY_NO_KEYRING=1`.
- **Release builds abort on panic and on integer overflow** (`Cargo.toml`). A reachable panic in code that handles outside input is therefore a remote crash. Keep `tests/fuzz.rs` covering every new parser.
- **Use only stable Rust, 1.89 or newer** (`rust-version` in `Cargo.toml`). CI tests both 1.89 and the newest stable.

## What each file does

### Top level

| File | What it does |
|---|---|
| `Cargo.toml` | The package: dependencies (with the reason for each group), and build profiles. The release build checks for overflow and aborts on panic. |
| `Cargo.lock` | The exact version and checksum of every dependency; builds use `--locked`, so a swapped package is refused. |
| `README.md` | The user guide: quick start, install, how it works, threat model, development. |
| `install.sh` | The Linux/macOS installer: builds with `--locked` and replaces `~/.local/bin/chatty` in one step. |
| `install.bat` | The Windows entry point (double-click). Runs `install.ps1`, and keeps the window open at the end. |
| `install.ps1` | The Windows installer: builds into `%LOCALAPPDATA%\chatty` and adds `bin\` to the user's PATH (no admin needed). |
| `rustfmt.toml` | Formatting rules (lines up to 140 characters). |
| `.gitattributes` | Keeps Windows line endings in `.bat` and `.ps1` files, which `cmd.exe` needs. |
| `.gitignore` | Ignores the `target/` build folder. |
| `.github/workflows/tests.yml` | CI on Linux and Windows: tests on Rust 1.89 and the newest stable, lints, `cargo audit`, and real installs with each installer. Actions are pinned by commit. |

### `src/`: the program

| File | What it does | Security role |
|---|---|---|
| `main.rs` | The `chatty` binary: starts the command line. | — |
| `lib.rs` | Declares the modules; forbids `unsafe` code (`#![deny(unsafe_code)]`). | `unsafe` is allowed only in `hardening.rs`. |
| `cli.rs` | Every `chatty <command>` (setup, add, invite, serve, chat …) and the chat shell's slash commands. Also reads passphrases. | Passphrases go in a fixed, wiped buffer. Safety-number confirmation; asks before adopting an invite's relay; warns when rollback protection is off. |
| `cli/tests.rs` | Unit tests for `cli.rs`: commands and the chat shell, with a scripted screen. | — |
| `crypto.rs` | Identity keys (Ed25519), the signed X25519 handshake, session keys (HKDF), the per-message hash ratchet and ChaCha20-Poly1305 encryption, and passphrase-sealed key files (scrypt). | The cryptographic core. RFC known-answer tests pin it to the standard. |
| `client.rs` | The client: logs in to a relay, runs handshakes and sessions with each friend, sends and receives messages and files, and tracks delivery and re-keying. All state lives in one task (an actor). | Signs only for the relay it dialed. Re-checks each friend's key on every message. Refuses replayed handshake requests. Warns about withheld messages. |
| `server.rs` | The relay: authenticates logins, routes sealed messages between online friends, and enforces limits. | Per-IP and global connection caps checked before TLS, 4 KiB frames and one deadline before login, rate limit, byte-bounded queue per client, optional member list. |
| `protocol.rs` | The wire format: message types, strict field checks, and length-prefixed framing. Also holds the printable-text rules. | Frame size checked before reading; every field validated; `check_text` and `printable` keep control characters out. |
| `json.rs` | Strict JSON parsing (no duplicate keys, typed numbers) and a canonical writer identical to Python's output. | Linear-time duplicate check. Signed `store.json` depends on the writer being exact, byte for byte. |
| `chats.rs` | Conversations (direct or group) and the encrypted message body: text, acknowledgement, or file part. Pads every message to fixed sizes. | Padding hides message length from the relay; bodies are validated after decryption. |
| `files.rs` | Sending and receiving files as encrypted parts: reading, size and rate limits, checking, and saving under a safe name. | Safe names (path parts, control characters and Windows device names removed), SHA-256 checked, never follows symlinks, never opens a received file. |
| `keystore.rs` | The on-disk store in `~/.chatty`: your sealed identity, verified contacts, groups and relay, all signed by you. Also the rollback anchor kept in the OS keyring. | Detects tampering and rollback, failing closed; private files (0600 in a 0700 directory). |
| `invite.rs` | Invite codes (`chatty1.…`): one line holding a username, public key and optional relay, with a checksum against typos. | Parsed strictly; grants nothing on its own (safety numbers do). |
| `tls.rs` | TLS for relays: a self-signed certificate on first use, and clients that pin its fingerprint (or use system certificate authorities). | The pin is checked inside the TLS handshake, in constant time. |
| `hosting.rs` | Finds the address friends can reach a home relay on: asks the router over UPnP, forwards the port, or asks a web service for the public address. | Accepts only a router that points at itself; router text is filtered before display. |
| `hardening.rs` | Best-effort memory protection: no core dumps, no same-user debugger attach (Linux). | The only file allowed `unsafe`. |
| `screen.rs` | How lines look (styles, notices), plus the plain screen (for pipes) and the simple line-editor screen. | Filters unprintable characters as anything is written (the second line of defence). |
| `app.rs` | The full-screen chat app (ratatui): chats on the left, messages on the right, menus instead of commands to remember. | Asks yes-or-no questions with "No" first and the real question as the title; caps pasted input. |
| `logging.rs` | The relay's log: timestamped records to standard error, or silent. | Every record is filtered to one printable line. |

### `tests/`: integration tests

| File | What it tests |
|---|---|
| `tests/common/mod.rs` | Shared test harness: a real relay and clients on localhost, plus a "spy" that sees and can tamper with routed messages, to play a malicious relay. |
| `tests/server.rs` | The relay against hand-made, sometimes malicious, clients: login, caps, limits, rate limits, slow readers, and the pre-login frame cap and deadline. |
| `tests/client.rs` | End to end: clients chatting through a real relay, including impostors, misrouted, replayed or withheld messages, re-keys and file transfers. |
| `tests/cli.rs` | The real `chatty` program driven through pipes: two friends set up, exchange invites, run a relay and chat. |
| `tests/fuzz.rs` | Mutation fuzzing of every parser of outside input; nothing may panic, and no forgery may be accepted. `CHATTY_FUZZ_ROUNDS` sets the length. |

### `reports/` and `research_notes/`: documents

| File | What it is |
|---|---|
| `reports/Rust port security review.md` | The security review of the Rust rewrite: findings, with the reasoning for each. |
| `reports/Rust port security review - handover.md` | That review's working notes: what was checked, file by file (its line numbers are for `b7dd17b`). |
| `reports/Rust port security fixes.md` | What was fixed for each finding and in the second pass, with the test that proves each fix, and what is still open. |
| `reports/Chatty remaining security gaps.md` | An earlier report (from the Python era) on the design's remaining gaps and the best-value changes to close them. |
| `reports/Handoff - repository map and state.md` | This file. |
| `research_notes/Chatty remaining security gaps/endpoint_compromise.md` | Research: defending against malware or theft on the user's device. |
| `research_notes/Chatty remaining security gaps/local_state_rollback.md` | Research: detecting an old contact list put back (the keyring anchor's background). |
| `research_notes/Chatty remaining security gaps/message_deletion_detection.md` | Research: how Signal, MLS and others detect deleted or reordered messages. |
| `research_notes/Chatty remaining security gaps/relay_metadata_protection.md` | Research: hiding who talks to whom from the relay. |
