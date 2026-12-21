# Handoff: Chatty, where things stand and what each file does

Chatty is an end-to-end encrypted command-line messenger for a small circle of friends, written in Rust (0.3; 0.1 was Python). Friends chat through a relay that one of them runs. The relay passes along sealed messages and never sees what they say.

## Where things stand

- **0.3 (branch `claude/gracious-gates-geehif`): faster files, ready-made installs.** Measured with `tests/throughput.rs` on one machine, through a real relay with the default limits: a file went at 0.12 MiB/s in 0.2; in 0.3 at 24 MiB/s (no added latency), 14.6 MiB/s with 50 ms round trips between each client and the relay, 8 MiB/s with 100 ms. How:
  - Protocol version 3: frames up to 512 KiB (were 64 KiB), ciphertexts up to 256 KiB, file parts of 252 KiB (were 20 KiB) whose data follows the body's JSON raw, after a zero byte, instead of as base64 inside base64.
  - Flow control instead of a fixed pace: a sender keeps at most 8 parts per recipient unconfirmed (`Options::file_window`), and the recipient acks every other part at once. The pace cap rose from 6 to 100 parts a second; the relay's rate limit from 10 to 200 messages a second (bursts of 400).
  - The relay queues up to 8 MiB per client (was 1 MiB) and at most 256 MiB for all clients together (new): past that a message bounces instead of the relay growing.
  - `hello` carries `version: 3`. A 0.3 relay tells an older client to upgrade, and a newer one that the relay must; a 0.2 relay hangs up on a hello with a version, which a 0.3 client explains. **0.2 and 0.3 cannot talk to each other**: friends upgrade together. Files, invite codes and keys are unchanged.
  - The default file size limit is 1 GB (was 25 MB).
  - **Setup is one command.** `curl -fsSL https://raw.githubusercontent.com/Symantas/chatty/main/install.sh | sh` (or `irm .../install.ps1 | iex` on Windows) installs the program, puts it on PATH and starts `chatty` setup, which suggests a username from the login name (accents transliterated: "Šarūnas" → `sarunas`). The installers take the program next to them (a release archive), else download a release (through `gh` when it is logged in, which also works while the repository is private) and check its SHA-256, else build from source: the local checkout, or the source downloaded the same way; `install.sh` installs Rust with rustup if it is missing (`install.ps1` asks for it). PATH: `install.sh` adds one line to the shell's startup file (zsh, bash, fish or `~/.profile`; `--no-modify-path` skips it), `install.ps1` the user's PATH in the registry. Setup starts only on a first install with a terminal (`--no-setup`, `-NoSetup`, `install.bat /quiet` skip it). `CHATTY_VERSION` picks a release, `CHATTY_RELEASE_URL` a mirror.
  - **Releasing is automatic.** `release.yml` runs when `version` in `Cargo.toml` changes on `main` (or on a `v*` tag, or by hand): a draft release `v<version>` on that commit, static Linux (x86-64, ARM64), macOS (ARM, Intel) and Windows programs built, tested and added to it, then `SHA256SUMS`, then the release is published as the latest. A version already released is skipped. **Not run yet**: CI is blocked (below), so the first merge of 0.3 into `main` will be its first run.
  - Tested here: all tests, clippy and rustfmt on Linux; a static musl build; `install.sh` piped from a local HTTPS server (download, upgrade, tampered checksum refused, PATH line added once, setup started under a pseudo-terminal), from an archive, and with no release (source fetched through `gh` and built); `install.ps1` run as `irm | iex` under PowerShell 7 on Linux (download and checksum; the registry PATH part needs Windows). Not on Windows or macOS.
- **`main` is at `faa27c9`**, the merge of PR #10 (the security fixes). Every finding from the Rust port review is fixed or mitigated; see `reports/Rust port security fixes.md`.
- **Tests:** 214 (and the throughput benchmark, ignored by default), all passing on Linux in debug and release builds (`cargo test --locked`, `cargo test --locked --release`). `cargo clippy --locked --all-targets -- -D warnings` and `cargo fmt --check` are clean. `cargo audit` finds no vulnerabilities, but flags 4 crates as unmaintained.
- **CI has not run on these changes.** GitHub refuses to start any job until the account's Actions billing or spending limit is fixed (Settings → Billing & plans). The first run will also confirm the `actions/checkout` commit pin, which was set from memory.
- **Not tested on Windows or macOS** since the fixes. CI covers Windows once it runs.

### Open items, most important first

1. ~~Handshake requests carry no date~~: closed in 0.3 by the three-message handshake (Init, Reply, Confirm, each bound to relay, usernames and version), see README "How it works".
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
| `LICENSE` | Apache License 2.0 (also `license` in `Cargo.toml`); copied into every release archive. |
| `SECURITY.md` | How to report a vulnerability privately (GitHub's private reporting), which versions get fixes, where the known gaps are listed. |
| `install.sh` | The Linux/macOS installer, also run as `curl … \| sh`: the ready-made program next to it, else a release (SHA-256 checked, through `gh` if logged in), else a `--locked` build (installing Rust if needed); replaces `~/.local/bin/chatty` in one step, adds it to PATH and starts setup on a first install. |
| `install.bat` | The Windows entry point (double-click). Runs `install.ps1`, and keeps the window open at the end. `/source` builds from source; `/quiet` skips setup and the pause. |
| `install.ps1` | The Windows installer, also run as `irm … \| iex`: as `install.sh`, into `%LOCALAPPDATA%\chatty`, adds `bin\` to the user's PATH (no admin needed) and starts setup on a first install. |
| `rustfmt.toml` | Formatting rules (lines up to 140 characters). |
| `.gitattributes` | Keeps Windows line endings in `.bat` and `.ps1` files, which `cmd.exe` needs. |
| `.gitignore` | Ignores the `target/` build folder. |
| `.github/workflows/tests.yml` | CI on Linux and Windows: tests on Rust 1.89 and the newest stable, lints, `cargo audit`, and real installs with each installer, from source and from a release archive. Actions are pinned by commit. |
| `.github/workflows/release.yml` | When `Cargo.toml`'s version changes on `main` (or on a `v*` tag): a draft release, the program built and tested for five targets and added to it, then `SHA256SUMS`, then the release is published. |

### `src/`: the program

| File | What it does | Security role |
|---|---|---|
| `main.rs` | The `chatty` binary: starts the command line. | — |
| `lib.rs` | Declares the modules; forbids `unsafe` code (`#![deny(unsafe_code)]`). | `unsafe` is allowed only in `hardening.rs`. |
| `cli.rs` | Every `chatty <command>` (setup, add, invite, serve, chat …) and the chat shell's slash commands. Also reads passphrases. | Passphrases go in a fixed, wiped buffer. Safety-number confirmation; asks before adopting an invite's relay; warns when rollback protection is off. |
| `cli/tests.rs` | Unit tests for `cli.rs`: commands and the chat shell, with a scripted screen. | — |
| `crypto.rs` | Identity keys (Ed25519), the three-message signed X25519 handshake, session keys (HKDF), the per-message hash ratchet and ChaCha20-Poly1305 encryption, and passphrase-sealed key files (scrypt). | The cryptographic core. RFC known-answer tests pin it to the standard. |
| `client.rs` | The client: logs in to a relay, runs handshakes and sessions with each friend, sends and receives messages and files, and tracks delivery and re-keying. All state lives in one task (an actor). | Signs only for the relay it dialed. Re-checks each friend's key on every message. Installs a session only once the peer signed its fresh key (replayed handshakes change nothing). Warns about withheld messages. |
| `server.rs` | The relay: authenticates logins, routes sealed messages between online friends, and enforces limits. | Per-IP and global connection caps checked before TLS, 4 KiB frames and one deadline before login, rate limit, byte-bounded queue per client, optional member list. |
| `protocol.rs` | The wire format: message types, strict field checks, and length-prefixed framing. Also holds the printable-text rules. | Frame size checked before reading; every field validated; `check_text` and `printable` keep control characters out. |
| `json.rs` | Strict JSON parsing (no duplicate keys, typed numbers) and a canonical writer identical to Python's output. | Linear-time duplicate check. Signed `store.json` depends on the writer being exact, byte for byte. |
| `chats.rs` | Conversations (direct or group) and the encrypted message body: text, acknowledgement, or file part. Pads every message to fixed sizes. | Padding hides message length from the relay; bodies are validated after decryption. |
| `files.rs` | Sending and receiving files as encrypted parts: reading, size and rate limits, checking, and saving under a safe name. | Safe names (path parts, control characters and Windows device names removed), SHA-256 checked, never follows symlinks, never opens a received file. |
| `keystore.rs` | The on-disk store in `~/.chatty`: your sealed identity, verified contacts, groups and relay, all signed by you. Also the rollback anchor kept in the OS keyring. | Detects tampering and rollback, failing closed; private files (0600 in a 0700 directory). |
| `invite.rs` | Invite codes (`chatty1.…`): one line holding a username, public key and optional relay, with a checksum against typos. | Parsed strictly; grants nothing on its own (safety numbers do). |
| `tor.rs` | Reaching relays through the Tor on this computer: a strict SOCKS5 client (RFC 1928/1929) with a fresh circuit per connection, and v3 `.onion` name checks. Also `OnionService`: a Tor of Chatty's own that runs the relay as an onion service. | Names go to Tor unresolved (no DNS leak); never a direct connection when Tor is on; `.onion` relays never dialed without Tor. The onion service's Tor exports circuit IDs (the relay limits per circuit) and dies with Chatty. |
| `mesh.rs` | Relay-free mode's connection manager: your `Inbox` (a relay on 127.0.0.1 that carries messages only to and from you, also taking connections from Tor) and the `Mesh` (one `Client` logged in to your inbox, one per friend's inbox you dialed; dial on start, redial after a drop, one link per pair, routing per friend). | A friend at your inbox (proven by their login) is always preferred over a link you dialed, so a forged inbox address never wins over the real friend. A link to a friend's inbox carries that friend only. `chatty direct` and `chat_direct` in `cli.rs` run it. |
| `tor_bundle.rs` | Finds the `tor` to run, and gets the Tor Project's Expert Bundle for those who have none. | One exact file, pinned by SHA-256 in the source, over HTTPS, only after the user agrees. |
| `tls.rs` | TLS for relays: a self-signed certificate on first use, and clients that pin its fingerprint (or use system certificate authorities). | The pin is checked inside the TLS handshake, in constant time. |
| `hosting.rs` | Finds the address friends can reach a home relay on: asks the router over UPnP, forwards the port, or asks a web service for the public address. | Accepts only a router that points at itself; router text is filtered before display. |
| `hardening.rs` | Best-effort memory protection: no core dumps, no same-user debugger attach (Linux). | The only file allowed `unsafe`. |
| `screen.rs` | How lines look (styles, notices), plus the plain screen (for pipes) and the simple line-editor screen. | Filters unprintable characters as anything is written (the second line of defence). |
| `welcome.rs`, `welcome/tests.rs` | The full-screen pages before the chat: permissions, name and passphrase, swapping codes, comparing numbers, and unlocking. What they do goes through the trait `Host` (`Pages` in `cli.rs`). | Nothing is watched or fetched before it is allowed; passphrases stay in one wiped buffer; "No" is the first answer to "Is this their number?". |
| `install.rs` | Chatty installing itself for this user (Start menu or `.desktop` entry, PATH) and the clipboard. | No administrator rights; nothing outside the user's own folders. |
| `look.rs` | The colours, what the terminal can show, and a canvas to draw pixels and text on. | — |
| `window.rs` | The terminal as a window: opened once and handed from the pages to the chat, with the mouse; keys that come all at once are taken as a paste (Windows). | Gives the terminal back on a panic, on an error and before anything is printed. |
| `motion.rs` | Values that glide, and pages that melt into the next. By the clock, not by frames; `CHATTY_STILL=1` turns it off. | — |
| `rings.rs` | The rings of light: a shape from a hash of a public key, lit and cast as half blocks or braille, with its depth so that two can move through each other. | Decoration only: comparing safety numbers is what proves a key. |
| `app.rs` | The full-screen chat app (ratatui): chats on the left, messages in the middle, rings on the right, menus instead of commands to remember. | Asks yes-or-no questions with "No" first and the real question as the title; caps pasted input. |
| `logging.rs` | The relay's log: timestamped records to standard error, or silent. | Every record is filtered to one printable line. |

### `tests/`: integration tests

| File | What it tests |
|---|---|
| `tests/common/mod.rs` | Shared test harness: a real relay and clients on localhost, plus a "spy" that sees and can tamper with routed messages, to play a malicious relay. |
| `tests/throughput.rs` | Ignored by default: how fast a file travels through a real relay, optionally with round-trip time added (`CHATTY_BENCH_MB`, `CHATTY_BENCH_RTT_MS`). |
| `tests/server.rs` | The relay against hand-made, sometimes malicious, clients: login, caps, limits, rate limits, slow readers, and the pre-login frame cap and deadline. |
| `tests/client.rs` | End to end: clients chatting through a real relay, including impostors, misrouted, replayed or withheld messages, re-keys and file transfers. |
| `tests/cli.rs` | The real `chatty` program driven through pipes: two friends set up, exchange invites, run a relay and chat. |
| `tests/tor.rs` | Chatting through a stand-in Tor (a SOCKS5 proxy) in front of a real relay: names reach Tor unresolved, separate circuits, no fallback to a direct connection, `.onion` relays only through Tor. |
| `tests/mesh.rs` | Relay-free mode with several people, each with an inbox, behind a stand-in Tor that knows their onion addresses (with PROXY headers): who dials, dialing again while Tor is not ready, starting at once, a dropped link, groups and files over several links, removed contacts, a forged inbox address. |
| `tests/fuzz.rs` | Mutation fuzzing of every parser of outside input; nothing may panic, and no forgery may be accepted. `CHATTY_FUZZ_ROUNDS` sets the length. |

### `reports/` and `research_notes/`: documents

| File | What it is |
|---|---|
| `reports/Rust port security review.md` | The security review of the Rust rewrite: findings, with the reasoning for each. |
| `reports/Rust port security review - handover.md` | That review's working notes: what was checked, file by file (its line numbers are for `b7dd17b`). |
| `reports/Rust port security fixes.md` | What was fixed for each finding and in the second pass, with the test that proves each fix, and what is still open. |
| `reports/Chatty remaining security gaps.md` | An earlier report (from the Python era) on the design's remaining gaps and the best-value changes to close them. |
| `reports/Relay-free mode - design.md` | The plan for relay-free mode: every person's Chatty an onion inbox, friends connected directly over Tor. Being built: its Progress list says how far. |
| `reports/Handoff - repository map and state.md` | This file. |
| `research_notes/Chatty remaining security gaps/endpoint_compromise.md` | Research: defending against malware or theft on the user's device. |
| `research_notes/Chatty remaining security gaps/local_state_rollback.md` | Research: detecting an old contact list put back (the keyring anchor's background). |
| `research_notes/Chatty remaining security gaps/message_deletion_detection.md` | Research: how Signal, MLS and others detect deleted or reordered messages. |
| `research_notes/Chatty remaining security gaps/relay_metadata_protection.md` | Research: hiding who talks to whom from the relay. |
