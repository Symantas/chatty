# Rollback protection for locally stored security state (Chatty contacts/groups file)

Threat restated: attacker can write the user's files and holds an older, validly signed `state.json` (signed by the user's own identity key). A signature proves *authenticity*, never *freshness*; freshness needs a reference value (counter/hash/epoch) the attacker cannot also roll back. Every mechanism below differs only in *where that reference lives*.

## 1. What mechanisms exist (hardware counters, trusted storage, time/epochs, peer/server anchoring, transparency logs, hash chains)?

### Takeaway
There are four families: (a) local tamper-resistant monotonic storage (TPM NV counters, RPMB-backed Android Keystore rollback resistance, secure enclaves); (b) distributed/peer anchoring (ROTE-style counters held by other parties, gossip of hashes); (c) public append-only logs / key transparency (CONIKS, SEEMless/Parakeet → WhatsApp AKD, Apple CKV, Signal 2026); (d) hash chains/version numbers, which only turn rollback into *detectable forks* once some other party remembers the head. A purely local, software-only design cannot prevent rollback by an attacker who controls all of the user's storage.

### Cited Findings
- TPM 2.0 NV counter index: 8-octet value, modifiable only via TPM2_NV_Increment; exposed on Linux by `tpm2_nvdefine ... -a "...|nt=1"` and `tpm2_nvincrement` — [tpm2-tools man page](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_nvincrement.1/)
- TPM counters are 64-bit, only increment, are initialised on first increment to the largest value any counter has ever had on that TPM, and "can never roll back, even by deleting and re-creating the index" — [A Practical Guide to TPM 2.0, NV Counter Index (mirror)](https://ebrary.net/24775/computer_science/counter_index); [Springer: NV Indexes](https://link.springer.com/chapter/10.1007/978-1-4302-6584-9_11)
- Android KeyMint `Tag::ROLLBACK_RESISTANCE`: "once a key is deleted with deleteKey or deleteAllKeys, the secure hardware ensures it's never usable again"; implemented by storing key metadata in trusted storage, "usually replay protected memory blocks (RPMB)"; creation may fail when that storage is full — [AOSP KeyMint functions](https://source.android.com/docs/security/features/keystore/implementer-ref)
- AOSP explicitly notes that without rollback resistance "an attacker who has previously managed to retrieve the key material could potentially restore it" — [AOSP KeyMint functions](https://source.android.com/docs/security/features/keystore/implementer-ref)
- StrongBox (Android 9+) is a discrete secure element / iSE KeyMint with secure storage and tamper resistance; slower and more resource constrained than TEE — [Android Keystore system](https://developer.android.com/privacy-and-security/keystore); [AOSP hardware best practices](https://source.android.com/docs/security/best-practices/hardware)
- ROTE (USENIX Security 2017): "a single platform cannot efficiently prevent rollback"; instead enrolls enclaves on multiple platforms that jointly maintain monotonic counters; the only way to violate integrity is to reset *all* participants; faster than local NVRAM counters — [ROTE paper](https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-matetic.pdf); [USENIX page](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/matetic)
- Memoir (IEEE S&P 2011): stores a concise summary of request history in protected TPM NVRAM, allows only safe replays after crashes (crash-safety is the hard part), and minimises NVRAM writes because frequent writes are impractical — [Microsoft Research](https://www.microsoft.com/en-us/research/publication/memoir-practical-state-continuity-for-protected-modules/); [IEEE Xplore](https://ieeexplore.ieee.org/document/5958041/)
- SUNDR (OSDI 2004): fork consistency — if an untrusted server hides even one change from a user, the two users "will never again see one another's changes", which is easily detected by any out-of-band comparison — [SUNDR paper](https://www.usenix.org/legacy/event/osdi04/tech/full_papers/li_j/li_j.pdf)
- CONIKS (USENIX Security 2015): users monitor their own key bindings (<20 kB/day) and collectively audit a provider for non-equivocation (2.5 kB/provider/day) — [CONIKS paper](https://www.cs.wm.edu/~smherwig/readings/papers/15-sec-coniks.pdf); [USENIX](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/melara)
- WhatsApp's AKD is an append-only directory ("existing records aren't deleted or updated"), batched into epochs, based on CONIKS, SEEMless and Parakeet; open-source Rust library — [Meta Engineering 2023](https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/); [facebook/akd](https://github.com/facebook/akd)
- Cloudflare audits WhatsApp's KT (Plexi auditor) — [Cloudflare blog](https://blog.cloudflare.com/key-transparency/)

### Inferences
- A TPM NV counter is the closest local analogue to "stop the attacker from restoring the old file": sign `(state, counter)` and require `counter == TPM value`. It protects against an attacker with file-write access but *not* one with root who can themselves call `tpm2_nvincrement`/read the owner auth, and it binds state to one machine (backup/restore and multi-device break). Crash between file-write and increment must be handled (Memoir's core problem): e.g. accept `stored == tpm` or `stored == tpm+1` and then increment.
- Trusted wall-clock time alone does not prevent rollback (an old file with an old timestamp is still validly signed); it only enables expiry-based policies ("state older than N days needs re-confirmation").
- Hash chains (each state version signs hash of previous) make history tamper-evident but don't stop replay of the *entire* old prefix unless someone remembers the latest head — this is exactly fork consistency.

### Gaps
- Did not find primary docs of Apple Secure Enclave anti-replay counters (Apple Platform Security guide "Secure Storage Component" counter lockboxes) — not fetched; worth citing from Apple's guide if needed.
- No primary source found on TPM NV write-endurance numbers; only Memoir's qualitative statement.

## 2. What do Signal, WhatsApp, Matrix/Element, Keybase, Apple, password managers do?

### Takeaway
Mainstream messengers do not rely on the client's local file being fresh: they keep authoritative trust state in an end-to-end encrypted server-side store and/or a public append-only key-transparency log, and the client cross-checks. Locally, they rely on OS keystores for *confidentiality/integrity* of the DB key, not for anti-rollback. Password-manager research (ETH 2026) shows that absent such anchoring, a malicious server can downgrade/roll back state.

### Cited Findings
- **Apple iMessage Contact Key Verification (CKV, 2023):** when a user marks a contact verified, "the hash of the peer's account key is saved to an end-to-end encrypted CloudKit container and linked to the peer's contact card", synced across devices — [Apple Security Research blog](https://security.apple.com/blog/imessage-contact-key-verification/)
- CKV: devices compare KT data for their own identifiers against records in an E2EE CloudKit container maintained only by the user's devices; each device periodically queries its own account and verifies against the KT log; Messages "gossips log hashes" inside a small percentage of messages; Signed Mutation Timestamps with a 48-hour Maximum Merge Delay checked on-device; account-key change shows an error in the transcript — [Apple Security Research blog](https://security.apple.com/blog/imessage-contact-key-verification/); opt-in feature — [Apple Support](https://support.apple.com/en-us/118246)
- **Signal (Aug 11, 2026): "Automatic Key Verification"** based on key transparency: a log tree records registration/number/username changes, identifiers hidden via VRF and keyed hash; apps periodically check their own identifiers; Cloudflare and Trail of Bits act as third-party auditors who sign each version, preventing split views; complements (does not replace) safety numbers; needs the contact's phone number — [Signal blog](https://signal.org/blog/automatic-key-verification/); [Signal Support](https://support.signal.org/hc/en-us/articles/10223569377562-Automatic-Key-Verification); [Trail of Bits](https://blog.trailofbits.com/2026/08/11/how-trail-of-bits-helps-verify-the-integrity-of-your-signal-chats/)
- libsignal KT uses ECVRF-EDWARDS25519-SHA512-TAI and HMAC-SHA256 commitments (third-party review, 2025) — [Soatok review part 3](https://soatok.blog/signal-crypto-review-2025-part-3/)
- **Signal Desktop local storage:** since July 2024 the SQLCipher DB key is wrapped with Electron `safeStorage` (macOS Keychain; Linux kwallet/gnome-libsecret; Windows DPAPI); previously plaintext on disk. On Windows/Linux same-user malware can still unwrap it — [Signal-Desktop PR #6849](https://github.com/signalapp/Signal-Desktop/pull/6849); [SandboxAQ analysis](https://cryptographycaffe.sandboxaq.com/posts/protecting-signal-desktop-keys/); [BleepingComputer](https://www.bleepingcomputer.com/news/security/signal-downplays-encryption-key-flaw-fixes-it-after-x-drama/)
- **WhatsApp:** clients automatically verify contacts' keys against the append-only AKD; private keys stay on device — [Meta Engineering](https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/); NCC Group audited the AKD implementation — [NCC Group](https://www.nccgroup.com/research-blog/public-report-whatsapp-auditable-key-directory-akd-implementation-review/)
- **Matrix/Element:** verification is recorded as a *signature*: the verifier's user-signing key signs the other user's master key; trust is transitive via master→self-signing→device keys (MSC1756, merged 2019). These signatures are uploaded to the homeserver, so trust state is not only a local file — [MSC1756](https://github.com/matrix-org/matrix-doc/blob/master/proposals/1756-cross-signing.md); [matrix-js-sdk docs](https://matrix-org-matrix-js-sdk.mintlify.app/guides/cross-signing)
- **Keybase:** every user sigchain tail is a leaf in a global Merkle tree; each signature embeds the last-seen Merkle root hash (`body.merkle_root.hash_meta`); roots are published to Stellar (earlier Bitcoin) so a forked server can be caught — [Keybase Stellar anchoring](https://keybase.io/docs/server_security/merkle_root_in_stellar_blockchain); [Keybase Book](https://book.keybase.io/docs/server#meet-your-sigchain-and-everyone-elses); Keybase node-client changelog notes caching the last-fetched Merkle root to detect rollbacks — [keybase/node-client CHANGELOG](https://github.com/keybase/node-client/blob/master/CHANGELOG.md)
- **Password managers:** ETH Zurich (Feb 2026) built malicious servers and found 12 attacks on Bitwarden, 7 on LastPass, 6 on Dashlane, including integrity violations and downgrades of accounts to legacy crypto — [ETH Zurich news](https://ethz.ch/en/news-and-events/eth-news/news/2026/02/password-managers-less-secure-than-promised.html); [The Hacker News](https://thehackernews.com/2026/02/study-uncovers-25-password-recovery.html)

### Inferences
- Common pattern: *trust decisions are written somewhere the local attacker doesn't control* (E2EE cloud container, homeserver signatures, public log), and the client periodically reconciles. None of the surveyed messengers claims to defend a single offline device against a local attacker restoring an old DB; that threat is generally considered out of scope once the attacker has user-level write access (they could also just steal the unwrapped keys on Linux/Windows).
- Matrix-style "verification = signature over the peer's key" is instructive for *revocation*: removing trust should itself be a signed, monotonically-ordered event that others see, not just deletion from a local list.

### Gaps
- Could not find primary documentation of how Signal/WhatsApp mobile apps store the local "verified" flag or whether any anti-rollback is applied to it; Signal's blog doesn't describe locally cached tree heads.
- 1Password/Bitwarden local-vault rollback handling not found in primary docs.

## 3. What is feasible for a small Python CLI with no accounts, and what does each protect against?

### Takeaway
Cheapest meaningful step: keep a monotonic version counter + hash of the current state in a *separate* trust domain (OS keyring entry, and/or TPM NV counter where available), and propagate the latest state hash/version to peers over the existing E2EE channel so peers can flag stale state. None of these survive an attacker with full control of the user account and the OS keyring; they raise the bar from "copy a file back" to "also compromise keyring/TPM/peers".

### Cited Findings
- Python `keyring` supports macOS Keychain, Freedesktop Secret Service, KWallet and Windows Credential Locker as recommended backends — [jaraco/keyring README](https://github.com/jaraco/keyring)
- Its own security notes: on macOS "any Python script or application can access secrets created by keyring from that same Python executable without the operating system prompting"; no analysis documented for Windows/Secret Service/KWallet — [jaraco/keyring README](https://github.com/jaraco/keyring)
- Same-user malware on Linux/Windows can read OS secret-store items (observed for Signal Desktop's safeStorage key) — [SandboxAQ](https://cryptographycaffe.sandboxaq.com/posts/protecting-signal-desktop-keys/)
- `tpm2_nvdefine`/`tpm2_nvincrement` give a CLI path to a hardware counter — [tpm2-tools](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_nvincrement.1/)
- Peer anchoring works in principle: ROTE shows distributed counters defeat rollback unless all participants are reset — [ROTE](https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-matetic.pdf); gossiping hashes inside messages is deployed by Apple — [Apple Security Research](https://security.apple.com/blog/imessage-contact-key-verification/)

### Inferences (design options for Chatty, ranked by cost)
1. **Version counter inside the signed file + "last seen version/hash" in OS keyring (`keyring.set_password("chatty", "state_head", f"{version}:{sha256}")`).** Load: reject if file version < keyring version, or equal version with different hash. Protects against: file-only attackers (restoring from backup, sync folder, stolen disk copy written back). Does not protect against: attacker who can also write the keyring (same-user malware on Linux/Windows, headless Linux where keyring falls back to a file/`keyrings.alt`), or user wiping keyring. Must fail *closed* with a clear message and an explicit, user-confirmed "re-anchor" command. Consider also storing the head in a second place (e.g. inside the scrypt-sealed identity-key blob, which re-seals on each change) so restoring *both* files is required — note this is still defeated if attacker keeps both old copies together.
2. **Tie freshness to the sealed key blob:** include a random nonce/counter in the passphrase-sealed identity file and in the state signature; any state change re-seals. Only helps if the two files have different backup/rollback exposure — weak alone.
3. **TPM NV counter (optional, Linux with /dev/tpmrm0):** strongest local option vs. a non-root attacker; costs: tpm2-tools dependency, owner auth handling, crash-consistency (write file first with version n+1, then increment; accept tpm∈{n, n+1} on load), machine-binding breaks restore-from-backup and multi-device; not portable to macOS (no TPM; Secure Enclave not exposed for counters to Python). Probably an opt-in "paranoid mode".
4. **Peer-anchored freshness (fits no-account design):** include `(state_version, state_hash)` or a hash-chain head of the user's own contact/group changes in messages to friends (or have each friend store a signed "latest version I saw from you" and echo it back). On startup/first message, if a peer echoes a version higher than local, warn "your local state appears rolled back". Protects against local rollback as long as at least one peer is reachable and honest; mirrors SUNDR fork detection and Apple's hash gossip. Leaks a small amount of metadata (how often you change contacts) to friends.
5. **Relay-held anchor:** relay stores an opaque signed `(user_pubkey, version, hash)` blob; client checks it. Relay is untrusted, so it can itself serve an old blob (rollback) — only useful combined with (1)/(4); fork consistency at best.
6. **Make revocation sticky rather than deletable:** represent contact removal as a signed tombstone ("key X revoked at version n") and push it to peers/groups; also check a compromised key against a revocation list stored in keyring. Even if the file is rolled back, peers who got the tombstone can refuse/flag. Mirrors key-transparency "append-only, never delete".
7. **Full key transparency (CONIKS/AKD) is overkill** for a small no-account project: needs a log operator and auditors; the facebook/akd library is Rust. Worth mentioning only as future direction.
- Honest scope statement for docs: an attacker with persistent same-user code execution can also steal the passphrase or the unsealed key, so anti-rollback mainly targets the weaker "offline file write / restored backup / sync conflict" attacker.

### Gaps
- No verified info on what `keyring` falls back to on headless Linux in current versions (historically may fail or use `keyrings.alt` plaintext file) — should be checked in keyring docs before relying on it.
- No measured data on TPM availability among typical Linux desktop users.

## 4. Academic work on rollback/fork attacks

### Takeaway
The literature consistently concludes that rollback can only be prevented with some trusted monotonic storage (local NVRAM/TPM, as in Memoir) or by distributing state freshness across parties (ROTE); without either, the best achievable is fork consistency (SUNDR) — detection when parties compare notes. Key-transparency systems (CONIKS → SEEMless → Parakeet → deployed AKD/Apple/Signal) are the messaging-specific application of this idea.

### Cited Findings
- SUNDR: fork consistency guaranteed whether or not the server follows protocol; detection needs online communication between clients — [SUNDR](https://www.usenix.org/legacy/event/osdi04/tech/full_papers/li_j/li_j.pdf)
- Memoir: first system fully ensuring state continuity of a protected module; formal machine-verified safety proofs; key challenge is crash tolerance with limited NVRAM writes — [Microsoft Research](https://www.microsoft.com/en-us/research/publication/memoir-practical-state-continuity-for-protected-modules/)
- ROTE: rollback attacks include replaying old sealed data and forking by starting multiple instances; distributed counters give integrity unless all nodes are reset — [ROTE](https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-matetic.pdf)
- CONIKS: self-monitoring and non-equivocation auditing at low bandwidth — [CONIKS](https://www.cs.wm.edu/~smherwig/readings/papers/15-sec-coniks.pdf)
- WhatsApp AKD builds on CONIKS, SEEMless and Parakeet — [Meta Engineering](https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/)
- OPTIKS (USENIX Security 2024) is a later KT design — [ACM DL](https://dl.acm.org/doi/10.5555/3698900.3699144)
- Tamper-evident logging with TPM 2.0 counters (TRUST 2014) — [CMU paper](https://www.andrew.cmu.edu/user/liminjia/research/papers/securelogging-trust2014.pdf)

### Inferences
- Chatty's "peer echo" option is a lightweight instance of fork consistency: rollback becomes detectable as soon as the user talks to a friend who has seen a newer version.
- "Forking" matters too: an attacker could run a second copy of Chatty from the old state; only external anchors (peers) catch that, a local keyring counter does not if the attacker uses a different OS account/keyring.

### Gaps
- Did not review SEEMless (CCS 2019) or Parakeet (NDSS 2023) papers directly; cited only via Meta's statement.
- Did not review Nimble (Microsoft, NSDI 2024) or other recent TEE rollback papers (LCM, Narrator); may be worth a follow-up if TEE-based options matter.
