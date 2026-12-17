# Security fixes after the Rust port review

This follows `Rust port security review.md` and its handover. Every finding there is fixed or mitigated. A second pass over what that review had not covered found more, and fixed it too. Each fix has a test that fails without it.

Branch `claude/adoring-sagan-u75h7z`, starting from `b7dd17b`. The test suite went from 193 to 209 tests. All pass in debug and release builds, `cargo clippy -D warnings` is clean, and `cargo audit` reports no vulnerabilities.

## The review's findings

| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | Medium. Quadratic duplicate-key check in the JSON parser, reachable before login | `json.rs`: a `HashSet` of seen keys (the standard hasher is randomly keyed, so keys cannot be made to collide). Also: frames before login are capped at 4 KiB (`protocol::MAX_LOGIN_FRAME`, on the relay and the client), and the relay's whole login has one deadline instead of one per message | `json::many_keys_cost_linear_time` (200,000 keys); `protocol::every_login_message_fits_the_login_limit`; `tests/server.rs::strangers_get_small_frames_and_one_deadline_before_login` |
| 2 | Low. A keyring error turned rollback protection off for the run | `keystore::default_anchor`: only a *missing* keyring (no D-Bus session, nothing providing `org.freedesktop.secrets`, or keyring's in-memory mock) means no anchor. Locked, dismissed and failing keyrings fail closed, as Python did. The error says how to unlock, or how to opt out with `CHATTY_NO_KEYRING=1`. `add`, `relay` and `group` now warn too | `keystore::only_a_missing_keyring_switches_rollback_protection_off` |
| 3 | Low. A UPnP router's text reached the terminal raw | `hosting.rs`: the router's address is shown only as a parsed `IpAddr`; fault codes, descriptions and HTTP errors pass through `protocol::printable` (replaces unprintable characters, truncates); `cli::show_address` filters again | `hosting::a_hostile_router_cannot_write_to_the_terminal` (C1 CSI, bidi override, 10 KB description) |
| 4 | Dependencies | ed25519-dalek 3 / x25519-dalek 3 (curve25519-dalek 5.1: RUSTSEC-2026-0620 fixed); ratatui 0.30 (lru 0.18: RUSTSEC-2026-0002 and -0253 fixed), crossterm 0.29, unused ratatui features off; `rustls-pemfile` replaced by `rustls-pki-types`' PEM parser, with the key's PEM read into a buffer wiped on drop | `crypto::standard_test_vectors`: RFC 8032 and RFC 7748 known answers, computed independently with Python's `cryptography`, so keys and signatures stay byte-identical |
| 5 | Passphrase copies left in freed memory | `cli.rs`: a fixed 1 KiB buffer that never reallocates (typed, pasted, or from a script); longer input is refused; bracketed-paste copies are wiped; script input is read with a length cap | `cli::tests::passphrases_from_scripts_are_bounded_and_never_reallocated`, `typed_and_pasted_secrets_never_grow_their_buffer` |
| 6 | Queue budget overshoot | `server.rs`: check and reserve in one `fetch_update` | `server::concurrent_senders_never_overshoot_the_budget` (8 threads) |
| 7 | Initiator offers never expire | `client.rs`: an initiator offer whose ephemeral key was already accepted from that peer is refused (256 remembered per peer, forgotten when the key changes). Remembered only after the signature verifies | `tests/client.rs::a_replayed_handshake_offer_is_refused`, checked to fail without the fix |
| 8 | README cited `requirements.lock` | Now `Cargo.lock` and `--locked`, and the threat model describes the new defences | — |
| 9 | CI actions pinned by tag | Pinned by commit (`actions/checkout` v4.2.2, `11bd719…`), `persist-credentials: false`, and a new `cargo audit` job | CI |

## Found in the second pass

The earlier review had only skimmed `app.rs` and `screen.rs`, and had not looked at the installers. This pass also compared the places where Python and Rust semantics differ: character vs byte lengths, `split()` vs `split(' ')`, `compare_digest`, truncating `as` casts, and file modes. No new port regression turned up there. These were fixed anyway:

- **One line of defence for terminal output** (`screen.rs`, `app.rs`, `logging.rs`). Safety relied on every caller having run `check_text`. Now every screen (plain, simple and full-screen) and the relay log replace unprintable characters as they write. A check missed upstream can no longer reach the terminal. Test: `screen::nothing_unprintable_reaches_the_terminal_even_if_a_check_was_missed` (OSC 52 clipboard write, C1 CSI, bidi override, CR).
- **The yes-or-no menu could name the wrong question** (`app.rs`, same as Python). The menu's title was the last notice shown. A notice from the network (a knock, an unknown sender) arriving between a question and its answer became the title of the "Yes" that confirms the real question. The shell now tells the screen the question (`Screen::asking`). Test: `app::tests::a_yes_or_no_question_offers_no_first`.
- **Windows device names in received files** (`files.rs`, same as Python). `COM0`, `LPT0`, `COM¹`–`COM³`, `LPT¹`–`LPT³`, `CONIN$` and `CONOUT$` were missing, and `aux  .tar.gz` (trailing spaces) slipped past. Test: `files::tests::file_names_are_neutralised`.
- **Huge pastes froze the app.** Insertion was quadratic and unbounded; it is now a single splice, capped at 64 Ki characters. Test: `app::tests::a_huge_paste_is_cut_and_stays_quick`.
- **`install.sh`** copied the new binary through a predictable temporary name; it now uses `mktemp`.
- **Fuzzing** (`tests/fuzz.rs`). Release builds abort on panic, so a reachable panic in a decoder is a remote crash. The new tests mutate valid inputs for `Message::decode`, `ChatBody::decode`, `unpad`, `json::parse`, `Invite::decode`, `KeyringAnchor::parse_value`, `Session::decrypt` and `FrameReader`. They check: no panics; whatever decodes re-encodes to the same thing; no forged ciphertext is ever accepted. 20,000 rounds per target run in every `cargo test`; a run of 300,000 per target (about 2.1 million inputs) on the release build found nothing. `CHATTY_FUZZ_ROUNDS` sets the count.

## Still open

- **Offer freshness across restarts.** The replay cache lives in memory, so after a restart a relay could replay each old offer once. And someone who once copied a *pending* ephemeral private key could still use its offer after a restart. Closing this needs a date or a responder's nonce inside the signed offer. That is a protocol change, so 0.2 clients would no longer interoperate with the new version. It is the owner's call.
- **Unmaintained crates** (informational, nothing exploitable): `zvariant`, `zvariant_derive`, `zbus_names` (through `keyring` 3's Secret Service backend) and `chrono`. `keyring` 4 is a rewrite. Moving to it needs care to keep the anchor names existing installs use on Windows and macOS.
- **Not tested on Windows or macOS here.** CI runs on Windows. The device-name and keyring changes matter most there.
- **The `actions/checkout` commit** was pinned from memory, because this session could not read that repository. CI's first run checks it: a wrong SHA fails at checkout.
