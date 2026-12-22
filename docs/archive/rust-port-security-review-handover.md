# Handover: security review of the Rust rewrite

> **Status:** every finding below is fixed or mitigated, and the "not covered" areas have been reviewed and fuzzed. See `Rust port security fixes.md`. Line numbers below are for `b7dd17b` and no longer match.

The findings and their reasoning are in `reports/Rust port security review.md`. This file records **what was checked, where, and with what result**, so another session can continue without repeating the work.

## Context

- Repository `Symantas/chatty`, branch `claude/sweet-darwin-d4iwtp`. The review was of commit `b7dd17b`, the merge of PR #9. Line numbers below are for that commit.
- The Python original (0.1) was removed in commit `06c4fe7`. To get it back for comparison:
  `mkdir py && git archive 06c4fe7^ chatty tests | tar -x -C py`
- Method: each `src/*.rs` file was read next to `py/chatty/<same name>.py`. Findings were confirmed by running the release build (`cargo build --release --locked`) and by `cargo audit` (cargo-audit 0.23.0, RustSec database as of 2026-12-17).
- **No source code was changed.** The test suite was **not** run in this session.

## Findings to act on (open)

| # | Severity | Where | What | Suggested fix |
|---|---|---|---|---|
| 1 | Medium, regression | `src/json.rs:137-147` (`visit_map`, the `members.iter().any(...)` check) | Checking for duplicate keys takes quadratic time. The frame is reached before login, via `src/server.rs:547` (`login` → `reader.receive()`) → `src/protocol.rs:489` `receive_frame` → `src/protocol.rs:395` `decode` → `json::parse`. The rate limit (`src/server.rs:600`) applies only after login. | Keep a `HashSet<String>` of seen keys in `visit_map`. Optionally also refuse a pre-login frame larger than a `hello` can be. |
| 2 | Low, regression | `src/keystore.rs:317-328` (`default_anchor`) | Any keyring error other than `NoEntry` gives `NullAnchor`, so rollback protection is off for the run. Python failed closed. No warning appears for `unlock(store, true)` at `src/cli.rs:488` (`cmd_add`), `:521` (`cmd_relay`) and `:570` (`cmd_group`). | Use `NullAnchor` only when no keyring service exists; otherwise use `KeyringAnchor`, so errors fail closed. Warn for every command that unlocks. |
| 3 | Low, also in Python | `src/hosting.rs:379` (router address put in a note), `src/hosting.rs:273-279` (`fault`: `errorCode`/`errorDescription`), printed raw at `src/cli.rs:392-399` (`show_address`, `println!`) | Text from a device on the LAN posing as a UPnP router reaches the terminal unfiltered, so it can inject ANSI/OSC escape sequences. | Keep the router address only if it parses as an `IpAddr`; filter fault text with `protocol::is_printable_char` and truncate it. |
| 4 | Low / informational | `Cargo.lock` | `cargo audit` reported curve25519-dalek 4.1.3, RUSTSEC-2026-0620 (affects nightly AVX-512 builds only; the shipped build uses stable); lru 0.12.5 unsound (through ratatui, not reachable from input); 6 unmaintained crates (chrono, paste, rustls-pemfile, zbus_names, zvariant, zvariant_derive). | Say "build with stable" in the README; upgrade to dalek 5.1+ when practical; upgrade ratatui. |
| 5 | Note | `src/cli.rs:119-158` (`read_secret`) | `Zeroizing<String>` grows with `push`, so reallocations can leave unwiped copies of the passphrase. | Reserve capacity up front and cap the input length. |
| 6 | Note | `src/server.rs:182` (`deliver`) | Check-then-add on `queued` is two separate atomic steps, so the 1 MiB budget can be overshot by one frame per concurrent sender. | `fetch_update`. |
| 7 | Note, design (also in Python) | `src/client.rs:875-910` (`on_offer`), `src/crypto.rs:317` (`signed_payload`) | Initiator offers (`reply = false`) carry no freshness, so a relay can replay them and force a broken session (availability only). | Add a nonce or timestamp to the signed offer (protocol change). |
| 8 | Note | `README.md:480` | The threat model still cites Python's `requirements.lock`. | Change it to `Cargo.lock` / `--locked`. |
| 9 | Note | `.github/workflows/tests.yml` | `actions/checkout@v4` is pinned by tag, not by SHA (the workflow has `contents: read`). | Pin by SHA. |

### How to reproduce finding 1

Make a scratch crate outside the repo, with `chatty = { path = "<repo>" }` and `tokio = { version = "1", features = ["full"] }`. Build it with `--release` and `overflow-checks = true`. Then time `chatty::protocol::Message::decode` on these bytes:

```rust
let mut s = String::from("{\"type\":\"hello\"");
let mut i = 0u64;
loop { let item = format!(",\"{i:x}\":0"); if s.len() + item.len() + 1 > chatty::protocol::MAX_FRAME { break } s.push_str(&item); i += 1; }
s.push('}'); // 7,765 keys, 65,533 bytes
```

Results this session: 49 ms per decode, against 0.04 ms for a normal 64 KiB `hello`. Python's `json.loads(s, object_pairs_hook=...)` took 1.9 ms.

For the end-to-end test, start `RelayServer::start(RelayConfig::new("127.0.0.1", None, logging::silent()), "127.0.0.1", 0)` on a 2-worker runtime. Have 9 threads each loop: connect, write a length prefix plus `s`, read until the relay closes. During that flood, time `Client::connect(..., Security::Plain)` with a new username each time (the relay remembers name → key). Result: logins went from 0.8 ms to 816 ms, with about 33 attack frames/s (2.2 MB/s).

## What was checked, file by file (no problem found unless listed above)

### `src/crypto.rs`, compared with `crypto.py`
- `:96-104` `from_raw`: weak (small-order) Ed25519 keys are rejected (new in Rust).
- `:133-137` `verify`: `verify_strict`.
- `:197-222` `export_encrypted` and `:228-253` `try_import`: exact field set, format and kdf checks; scrypt log N limited to 14..=18 (`:242`); the header carrying N is authenticated as AAD (`:273`); the seed is zeroized.
- `:262-270` `passphrase_key`: an empty passphrase is refused.
- `:307-357` `Handshake::new` / `offer` / `complete`: refuses to handshake with itself; the signed payload (`:317-325`) is byte-identical to Python's; a reply signs the ephemeral key it answers; `was_contributory` rejects low-order points (`:350`); the ephemeral key is dropped after use.
- `:359-376` `derive_session`: canonical ordering, HKDF info, and the send/receive split all match Python.
- `:427-461` `Session::encrypt/decrypt`: counter limit, `MAX_SKIP` 1000, the chain is copied and committed only after authentication, replays are rejected; `counter + 1` (`:459`) cannot overflow because of `MAX_SKIP`.

### `src/protocol.rs`, compared with `protocol.py`
- `:59-68` `auth_payload`: same bytes as Python (domain ‖ nonce ‖ len(server) ‖ server ‖ username).
- `:78-93` `is_printable_char`: same categories as Python's `str.isprintable`.
- `:101-137`: username and server-name character sets, length limits.
- `:148-156` `Fields::new`: exactly the required and optional fields.
- `:241-248` `blob_value`: base64 must be canonical.
- `:341-356` `validate`, `:395-444` `decode`: every message type is checked field by field.
- `:489-500` `receive_frame`: the length is checked against `MAX_FRAME` before the buffer is allocated; `:460-468` the timeout covers the whole frame.
- `:531-539` `frame`: re-encoding a routed message cannot exceed `MAX_FRAME` (the ciphertext is limited to 32 KiB).

### `src/json.rs`, new in Rust (Python used the standard library)
- `:137-147` `visit_map`: **finding 1**.
- `:41-43` `parse`: serde_json with default features only (`cargo tree -e features -i serde_json`: no `arbitrary_precision`), so the visitor gets real integers; nesting stops at the 128-level recursion limit; trailing data, NaN and the BOM are refused (tests at `:254-282`).
- `:152-247` `dumps` / `write_str`: matches Python's `json.dumps(ensure_ascii=True)`; this matters because `store.json` signatures depend on it.

### `src/chats.rs`, compared with `chats.py`
- `:23-48` `pad` / `unpad`: strict, one valid padding per message.
- `:125-145` `validate`, `:168-187` `decode`: text uses `check_text`, the group uses the username rules, and kind and payload must agree.

### `src/server.rs`, compared with `server.py`
- `:434-448`: per-IP (canonical IP) and global caps checked **before** TLS (better than Python); `:453` TLS handshake timeout.
- `:542-563` `login`: identity checked, fresh nonce, signature over the relay's own name.
- `:565-589` `check_membership`: allowlist, or the first key for a name wins; `on_refused` is called only after the signature verified.
- `:592-608` `relay`: only routed messages and pings after login; token bucket 10/s, burst 30; idle timeout.
- `:621-638` `deliver_routed`: the authenticated sender is stamped; messages to yourself are refused.
- `:176-193` `deliver` and `:218-245` `write_loop`: byte-budget queue, slow clients dropped (**note 6**).
- `:496-501`: a reconnect replaces the old connection only after authentication.

### `src/client.rs`, compared with `client.py`
- `:196-267` `login`: a name other than the dialed address needs a pin (`:197`); TLS pin mismatch reported.
- `:269-294` `handshake_login`: refuses to sign unless the challenge names the dialed relay (`:285`).
- `:538-559` `Link::decrypt`: the previous session receives only, until the grace period ends.
- `:845-871` `current_key` / `forget`: the key is re-read for every message, and state is dropped when it changes.
- `:875-910` `on_offer`: stale replies are ignored; we answer only after the offer verifies (**note 7**).
- `:912-958` `on_cipher`: unknown senders are ignored; `counter - expected` (`:940`) cannot underflow.
- `:961-1005` `account`: saturating arithmetic.
- `:1128-1130` `associated_data`: binds sender and recipient.

### `src/tls.rs`, compared with `tls.py`
- `:79-103` `ensure_certificate`: the directory must hold only our files; 0700 directory, 0600 key.
- `:158-169` `pinned_config` and `:186-222` `PinnedVerifier`: the SHA-256 pin is compared in constant time **inside** the handshake, and TLS 1.2/1.3 signatures are still verified with the certificate's key. Stronger than Python, which compared after the handshake.

### `src/keystore.rs`, compared with `keystore.py`
- `:164-201` `State::parse`, `:213-216` `signed_bytes`: same bytes as Python.
- `:630-658` `verified`: exact field set; only your own decrypted key counts.
- `:604-627` `load_locked`: version and hash anchor logic identical to Python.
- `:660-673` `save`: the version increments; the anchor is written after the file.
- `:317-328` `default_anchor`: **finding 2**.
- `:587-597` lock file; `:711-720` `make_private_dir`; `:723-740` `write_private` (`create_new`, 0600, fsync, rename).
- `:498-533`: contacts are pinned, the same key cannot be under two names, removing a contact also removes it from groups.

### `src/files.rs`, compared with `files.py`
- `:93-120` `FilePart::validate`: the shape must match the size; ranges are checked before the subtraction at `:113`.
- `:170-191` `safe_name`: same steps as Python's `safe_name` (last path part, printable characters only, `<>:"|?*` removed, dots and spaces trimmed, length limits, device-name prefix).
- `:418-451` `start`: size limit, 3 transfers per sender, free-space check, private temporary file.
- `:454-487` `add`: in order, consistent, SHA-256 compared in constant time before the file gets its name.
- `:490-508` `reserve`: `symlink_metadata` plus `create_new`; existing files and symlinks are never touched.

### `src/invite.rs`, compared with `invite.py`
- `:80-106` `decode` / `parse`, `:120-138` `unarmor` (canonical base64, 4-byte checksum), `:143-155` `Reader` (bounds-checked).

### `src/hosting.rs`, compared with `hosting.py`
- `:133-159` `from_description`: the control URL must be on the description's host; `:268-271` `points_at`: the SSDP location must be the sender's IP over http; `:306-332` `fetch_with`: no redirects, 64 KiB cap.
- `:78-111` `is_public` and its helpers: public-IP filter.
- `:273-279` and `:379`: **finding 3**.

### `src/cli.rs` (parts relevant to security)
- `:119-158` `read_secret`: **note 5**; `:164-176` `ask_passphrase` hardens the process before asking.
- `:485-517` `cmd_add` / `add_invited`: asks before replacing the relay; `--yes` never replaces it.
- `:1621-1643` `chat_destination`: a pinned relay or system certificate authorities; there is no non-TLS path outside tests.
- `:748-768` `start_relay_here`: the certificate must match the saved fingerprint.
- `:859-873` `LiveMembers`: fails closed.
- `:888-897` `place`: the group label is confirmed against your own groups (same as Python's `_where`).
- `:1426-1454` `accept`: adds the key the user was shown, not a later knock under the same name.
- `:392-399` `show_address`: **finding 3**.

### Elsewhere
- `src/hardening.rs:14-33`: `RLIMIT_CORE = 0` plus `PR_SET_DUMPABLE`, same as Python.
- `src/lib.rs:2`: `#![deny(unsafe_code)]`; `unsafe` appears only in `hardening.rs`.
- Searching `src/` for `Command::new|process::` finds only `main.rs`'s `exit`: nothing is spawned or opened.
- Panic sweep (release builds abort on overflow and panic): no `unwrap`, `expect`, index or unchecked arithmetic on peer or relay data in `server.rs`, `client.rs`, `protocol.rs`, `chats.rs`, `files.rs`, `crypto.rs`, `json.rs` or `invite.rs`.
- `install.sh`: `cargo build --locked`; the binary is replaced in one step with `mv`.

## Not covered, or only partly covered

- `src/app.rs` (full-screen UI) and `src/screen.rs` were only skimmed: rendering, paste handling (`app.rs:579`, `:627`), path completion (`app.rs:411`). They display only text that was already validated, but no line-by-line review was done.
- `install.ps1` / `install.bat` were not reviewed.
- The test suites (`tests/`, `src/cli/tests.rs`) were not run and not reviewed for coverage.
- Nothing was tested on Windows or macOS. File privacy on Windows relies on the profile folder's ACLs (documented in the README).
- Fuzzing was not done. Good targets: `Message::decode`, `ChatBody::decode`, `Invite::decode`, `KeyringAnchor::parse_value`.
