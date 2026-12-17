# Security review of the Rust rewrite (Chatty 0.2)

The rewrite is faithful. Every security check in the Python version (0.1) has a Rust counterpart. Several are stricter, and none of the end-to-end cryptography was weakened. The review found one real regression worth fixing soon, one smaller regression, and a few low-severity items, most of which Python had too.

1. **Medium, new in Rust:** the relay can be slowed to a crawl before anyone logs in. The strict JSON parser checks for duplicate keys in quadratic time, so one crafted 64 KiB frame costs the relay about 49 ms of CPU, against 0.04 ms for a normal frame. Python spent about 2 ms on the same frame.
2. **Low, new in Rust:** if the OS keyring answers with an error at startup, rollback protection is quietly switched off for that run. Python refused to open the store instead.
3. **Low, also in Python:** text from a device on the local network that answers as a UPnP router is printed to the terminal unfiltered.
4. **Dependencies:** one advisory applies only to nightly-compiler builds, so the shipped build is unaffected. The others are unmaintained or unsound crates that network input cannot reach.

Method: every module in `src/` was read next to its Python original (recovered from commit `06c4fe7^`), and the findings were checked by running the release build. `cargo audit` was run against `Cargo.lock` with the RustSec database as of 2026-12-17.

## 1. A crafted frame makes the relay's JSON parser do quadratic work (medium, regression)

`json::StrictVisitor::visit_map` (`src/json.rs:137-147`) rejects duplicate keys by scanning every key already seen, for every new key:

```rust
if members.iter().any(|(k, _)| *k == key) { ... }
```

For an object with *n* keys that is *n²/2* string comparisons. A 64 KiB frame (the `MAX_FRAME` cap) holds about 7,800 short distinct keys, about 30 million comparisons. Python's `_no_duplicates` built a `dict`, which is linear.

The relay parses a connection's first frame before any authentication (`server::login` → `FrameReader::receive` → `Message::decode` → `json::parse`). The frame is fully parsed before it is rejected for having the wrong fields. Rate limiting starts only after login. So anyone who can reach the port can force this work, reconnecting after each refusal.

Measured with the release build (overflow checks on, as shipped):

| Input (64 KiB) | Rust `Message::decode` | Python `json.loads` + hook |
|---|---|---|
| normal hello with a long field | 0.04 ms | — |
| 7,765 distinct keys | **49 ms** | 1.9 ms |

The full scenario was also run: a relay on a 2-thread runtime, flooded by 9 connections from one IP (under the per-IP cap of 10) at about 2.2 MB/s. A legitimate login went from **0.8 ms to 816 ms**. More IPs, or a relay running inside the host's chat, which shares its runtime with the chat itself, make it worse. The README promises protection against "flooding and resource exhaustion", and this breaks that promise.

A malicious relay can send the same frames to clients, and friends can put them inside encrypted bodies. Both are already-trusted parties for availability, so the relay case is the one that matters.

**Fix:** keep a `HashSet<String>` of seen keys next to `members` in `visit_map`. That makes the check linear and keeps the duplicate rejection and member order unchanged. Add a test that times, or bounds the work for, a many-key object. Separately, parsing the pre-login frames on a blocking thread, or rejecting a `hello` frame bigger than a hello can be (a few hundred bytes), would cap the work even more.

## 2. A keyring error at startup turns rollback protection off (low, regression)

`keystore::default_anchor` (`src/keystore.rs:317-328`) probes the keyring once with `get_password()`. `Ok` or `NoEntry` gives a `KeyringAnchor`; **any other error** (keyring locked, unlock prompt dismissed, D-Bus timeout) silently gives `NullAnchor`. Rollback protection is then off for the whole run, because the choice is cached in a `OnceLock`.

Python chose the anchor by whether a real keyring *backend* exists (`backend.priority >= 1`). A backend that was present but failing then made `load()` raise, and the store refused to open: it failed closed. In Rust the same situation fails open.

The warning that protection is off (`warn_if_unanchored`) is skipped for commands that unlock with `quiet = true`: `chatty add`, `chatty relay` and `chatty group` (`src/cli.rs:488, 521, 570`). In that window, an old copy of `store.json` put back (a restored backup, a sync conflict: the README's in-scope case) is accepted silently. A contact the user removed, for example one with a compromised key, could come back.

**Fix:** treat only "no Secret Service / no keyring backend" (`keyring::Error::NoStorageAccess` caused by a missing service, or no platform store) as `NullAnchor`. Use `KeyringAnchor` for everything else, so that later `load()` errors fail closed as before. Also consider showing the "rollback protection is off" warning for every command that unlocks.

## 3. Router answers can put escape sequences into the operator's terminal (low, also in Python)

`hosting::find_address_with` copies text that a UPnP router sent into `Address::notes`: the router's claimed external address when it is not public (`hosting.rs`, "Your router's own internet address, {router}, ..."), and the SOAP fault's `errorCode` and `errorDescription` (`fault()`). `cli::show_address` prints these notes with `println!` (`src/cli.rs:396`). Nothing filters control characters on this path. Everywhere else the screen layer relies on input having been checked by `protocol::check_text`.

Discovery accepts any device on the local network whose SSDP answer points at itself. So a hostile device on the same LAN can send ANSI or OSC escape sequences to the terminal of someone running `chatty host` or `chatty serve`: it can rewrite what is on screen, and on some terminals set the window title or the clipboard. This is the same in Python, so it is not a regression.

**Fix:** keep `router` only if it parses as an IP address (show it with `IpAddr`'s `Display`), and pass the fault code and description through `is_printable_char`, truncated, before they go into a note.

## 4. Dependency advisories (`cargo audit`)

| Crate | Advisory | Affects Chatty? |
|---|---|---|
| curve25519-dalek 4.1.3 | RUSTSEC-2026-0620, AVX-512 scalar-multiplication bug | **Not in the shipped build.** For 4.x the faulty backend is used only when the crate is compiled with a **nightly** compiler and run on a CPU with AVX-512 IFMA. The installers and CI use stable. X25519 is explicitly unaffected; the worst case for Ed25519 is a valid signature rejected (denial of service, not forgery). The patched line is 5.1+, which means ed25519-dalek 3 / x25519-dalek 3. Until then, say "build with stable" in the README, or pin the backend with `--cfg curve25519_dalek_backend="serial"` for anyone who builds with nightly. |
| lru 0.12.5 (via ratatui) | RUSTSEC-2026-0002, -0253 (unsound) | No network input reaches it; it is ratatui's internal cache. Upgrade with ratatui. |
| chrono, paste, rustls-pemfile, zbus_names, zvariant, zvariant_derive | unmaintained | Informational. `rustls-pemfile` can be replaced by `rustls-pki-types`' PEM parsing. |

## Smaller observations

These are not vulnerabilities, but they are worth knowing:

- **The passphrase may leave unwiped copies.** `read_secret` grows a `Zeroizing<String>` with `push`. Each reallocation frees the old buffer *without* wiping it, so parts of the passphrase can stay in freed heap memory. That is weaker than the README's "passphrases are overwritten as soon as they are dropped". Fix: reserve capacity up front (for example 1 KiB) and refuse longer input.
- **The relay's queue budget can be exceeded slightly.** `ClientHandle::deliver` checks `queued + size > max` and then adds, in two separate atomic steps. Concurrent senders can overshoot the 1 MiB budget by up to one frame each. That is harmless at 100 connections; a `fetch_update` would make it exact.
- **Initiator handshake offers never expire (protocol design, unchanged from Python).** An offer with `reply = false` carries no freshness, so a relay can replay a friend's old offer at any time. The victim then installs a session the friend cannot use, gets "could not decrypt" warnings, and the next handshake repairs it. The relay can already drop everything, so this is availability only. But if someone once copied a *pending* ephemeral key from memory, that offer stays usable to them forever. A responder-chosen nonce, or a timestamp inside the signed payload, would close this.
- **The README is stale in one place.** The threat model still credits "the hash-pinned `requirements.lock`" (Python). It is now `Cargo.lock` with `--locked`.
- **CI pins actions by tag.** It uses `actions/checkout@v4`, not a commit SHA. The workflow has `contents: read` and runs no publishing steps, so the exposure is small.

## What was checked and held up

- **Crypto (`crypto.rs`).** The constructions are the same as Python's: domain-separated signed ephemeral X25519, HKDF-SHA256, a hash ratchet, and ChaCha20-Poly1305 with the counter and sender/recipient in the associated data. Rust adds checks Python did not have: weak (small-order) Ed25519 keys are rejected, `verify_strict` is used, `was_contributory` rejects low-order X25519 points, and secrets are zeroized. The keyfile's scrypt cost is bounded (2^14 to 2^18) and authenticated.
- **Protocol and parsing (`protocol.rs`, `json.rs`, `chats.rs`).** Frames are capped before allocation, and the read timeout covers the whole frame (no slowloris). Fields are checked exactly, base64 must be canonical, the printable-text rule matches Python's `isprintable`, and padding is strict. serde_json runs with default features (no `arbitrary_precision`), so the strict visitor sees real integers, and nesting stops at 128 levels.
- **Panics on hostile input.** Release builds abort on overflow and panic, so a reachable panic would be a remote crash. No `unwrap`, `expect`, index or unchecked arithmetic on peer or relay data was found: counters are bounded by `MAX_SKIP`, file-part arithmetic is range-checked before the subtraction, and the invite reader is bounds-checked.
- **The relay (`server.rs`).** Login signs the relay's own name; the per-IP and global caps are now checked *before* TLS (better than Python); the queue has a byte budget; the rate limit and idle timeout are the same as Python's; the authenticated sender is stamped on every routed message. The membership list fails closed.
- **The client (`client.rs`).** The pinned key is re-read for every message, and state is dropped when a key changes. Late or replayed replies are ignored. The previous session receives only, with the grace period as documented. Group labels are confirmed against your own groups (`TerminalListener::place`).
- **TLS (`tls.rs`).** The pin is enforced *inside* the rustls handshake, and the handshake signatures are still verified against the pinned certificate. That is stronger than Python, which compared fingerprints after the handshake.
- **Key store (`keystore.rs`).** Rust signs the same bytes as Python, byte for byte; only your decrypted identity's signature counts; version and hash anchoring are equivalent. Files are written atomically with mode 0600 in a 0700 directory, using `create_new`.
- **Files (`files.rs`).** Name sanitisation matches Python step by step (last path component only; control, format and Windows-reserved characters removed; device names prefixed). Files are written to a private temporary file, checked against the SHA-256, and only then renamed to a reserved name that never follows a symlink. Per-sender and size limits and free-space checks are the same. Nothing is ever opened or executed.
- **Invites (`invite.rs`) and `/accept`.** Invites are parsed strictly (canonical base64, checksum, bounds), and the relay in an invite is only adopted after asking. `/accept` adds the key the user was shown, so a second knock under the same name cannot swap it.
- **No `unsafe` outside `hardening.rs`** (`#![deny(unsafe_code)]`), and no processes are spawned anywhere.
