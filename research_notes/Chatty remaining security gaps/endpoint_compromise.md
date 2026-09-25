# Endpoint compromise: defences and damage limitation for Chatty (Python CLI E2EE messenger)

Context assumed: Ed25519 identity key sealed with ChaCha20-Poly1305 under scrypt (N=2^17); signed ephemeral X25519 handshake; per-direction symmetric hash ratchets (per-message forward secrecy) but no DH ratchet, so no post-compromise security (PCS) until a new handshake (on restart). Threat: malware running as the same user (keylogging, memory reads, code tampering), stolen device, memory disclosure.

## Q1. Post-compromise security: DH ratchet, periodic re-handshake, MLS updates, post-quantum additions

### Takeaway
PCS ("healing") needs fresh asymmetric randomness mixed into the session. A symmetric hash ratchet like Chatty's gives forward secrecy only: whoever steals the current chain key can derive every future message key. Adding a minimal DH ratchet (a new X25519 key in each message, or every N messages or T minutes) or a timed in-session re-handshake would let a session heal from a one-off state leak, but only against an attacker who no longer has access. It does nothing against malware that stays resident or has stolen the long-term identity key. Post-quantum additions (PQXDH, SPQR) are nice to have, not a priority for Chatty.

### Cited Findings
- Signal's spec on why the symmetric ratchet is not enough: "If an attacker steals one party's sending and receiving chain keys, the attacker can compute all future message keys and decrypt all future messages. To prevent this, the Double Ratchet combines the symmetric-key ratchet with a DH ratchet which updates chain keys based on Diffie-Hellman outputs." (Double Ratchet spec, Revision 4, 2025-11-04) — [Signal Double Ratchet spec](https://signal.org/docs/specifications/doubleratchet/)
- The same spec warns that recovery is limited: "a compromise of secret keys or of device integrity will have a devastating effect on the security of future communications." It also says to cap and expire stored skipped-message keys, because a malicious sender could otherwise force unbounded storage (DoS) — [Signal Double Ratchet spec](https://signal.org/docs/specifications/doubleratchet/)
- Cohn-Gordon, Cremers and Garratt formally defined PCS: "we study communication with a party whose secrets have already been compromised... under some conditions, practically relevant guarantees can still be achieved". The paper appeared at IEEE CSF 2016, pp. 164–178; full version is ePrint 2016/221 — [ePrint 2016/221](https://eprint.iacr.org/2016/221); [PDF](https://people.cispa.io/cas.cremers/downloads/papers/CCG-CSF2016-PCS.pdf)
- Alwen, Coretti and Dodis (EUROCRYPT 2019, LNCS 11476) formalised the Double Ratchet. It gives forward security, post-compromise security and immediate decryption together, a combination no earlier protocol achieved — [ePrint 2018/1037](https://eprint.iacr.org/2018/1037); [Springer](https://link.springer.com/chapter/10.1007/978-3-030-17653-2_5)
- Signal describes the Double Ratchet's PCS as coming from regular ECDH exchanges carried inside messages, which let the parties "agree on new shared secrets" without sending secret material — [Signal blog, SPQR, 2025-10-02](https://signal.org/blog/spqr/)
- MLS (RFC 9420) gets PCS from Update/Commit messages that refresh the leaf key and its direct path. The RFC says: "Update messages SHOULD be sent at regular intervals of time as long as the group is active". On frequency: "on the order of hours or days, not milliseconds", for example an Update each time a member sends after receiving, or daily otherwise — [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html)
- PQXDH (Revision 3, 2023-05-24; updated 2024-01-23) adds Kyber-1024 (ML-KEM) to X25519/X448 so that "harvest now, decrypt later" does not work. It "is not designed to provide protection against active quantum attackers", because authentication is still classical — [Signal PQXDH spec](https://signal.org/docs/specifications/pqxdh/)
- SPQR / Triple Ratchet (announced 2025-10-02) runs an ML-KEM-based ratchet alongside the Double Ratchet. Both keys go through a KDF, so an attacker has to break both ECDH and ML-KEM. It aims at FS and PCS against quantum attackers, uses chunking and erasure coding for large KEM keys, and can downgrade gracefully for older clients. Designers: Graeme Connell and Rolfe Schmidt — [Signal blog](https://signal.org/blog/spqr/); [SparsePostQuantumRatchet repo](https://github.com/signalapp/SparsePostQuantumRatchet)

### Inferences
- For Chatty's synchronous CLI (both parties online), the simplest PCS upgrade is a Double-Ratchet-style DH step. Each side attaches a fresh X25519 public key to its next message after receiving; the root key becomes KDF(root, DH(new_priv, peer_pub)); new chain keys come from that root. This is roughly 50–150 lines in the style of the Signal spec, using `cryptography`'s X25519 and HKDF.
- An even cheaper alternative is to automatically repeat the existing signed handshake inside the running session every N messages or T minutes, mixing the old root in. This heals at that granularity and reuses code that has already been reviewed. RFC 9420's "hours or days" guidance shows that coarse healing is accepted practice.
- Honest limits to state:
  - PCS helps against a passive attacker who took a snapshot (for example memory disclosure, or a stolen but locked device image). It does not help against resident malware, which sees every new key.
  - It does not help if the identity key is stolen. The attacker can then run new authenticated handshakes and man-in-the-middle future sessions, so identity-key protection (Q2) and key-change warnings or fingerprint re-verification matter.
  - An active attacker holding the chain key can also inject their own DH value first and keep control, which is a known limit of PCS.
- Post-quantum: adding ML-KEM to the handshake (a PQXDH-like hybrid) would guard against harvest-now-decrypt-later. SPQR-level engineering is out of scope. `cryptography` added ML-KEM only recently (not verified here), so this is optional future work.

### Gaps
- I could not open the CCS 2020 clone-detection paper, "Clone Detection in Secure Messaging: Improving Post-Compromise Security in Practice" (ACM DL returned 403). It is relevant because it detects an attacker who keeps using a stolen state; its details are not verified here.
- I did not check which `cryptography` release first exposed ML-KEM.

## Q2. Hardware-backed and OS-protected keys against same-user malware

### Takeaway
OS keychains (Linux Secret Service, Windows DPAPI, and macOS Keychain accessed through the Python `keyring` library) mainly protect data at rest: stolen disks and offline copies. They do little against malware running as the same user, which can usually ask for the secret the same way Chatty does. Hardware tokens (YubiKey PIV/OpenPGP, TPM, Secure Enclave) stop the key from being exfiltrated, but not from being used while the device is plugged in and unlocked. Touch policies turn silent misuse into misuse that needs the user's cooperation.

### Cited Findings
- Linux Secret Service (GNOME Keyring): when the keyring is unlocked (the login collection is unlocked whenever the user is logged in), any application can read any secret (CVE-2018-19358). Red Hat classed this as a design issue in the Linux desktop, not a vulnerability — [ArchWiki GNOME/Keyring](https://wiki.archlinux.org/title/GNOME/Keyring)
- Python `keyring` on macOS: "any Python script or application can access secrets created by keyring from that same Python executable without the operating system prompting the user for a password". Users can remove Python from a credential's allowed-apps list to force a prompt. For Secret Service, KWallet and Windows Credential Locker: "No analysis has been performed" — [keyring on PyPI](https://pypi.org/project/keyring/)
- Windows DPAPI (CryptProtectData), user scope: data is bound to the user's logon credentials. In practice any application running as that user can decrypt it if it gets hold of the blob. Machine scope (CRYPTPROTECT_LOCAL_MACHINE) lets any process on the machine decrypt — [Microsoft Learn CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata); [Managed DPAPI (MS blog archive)](https://learn.microsoft.com/en-us/archive/blogs/shawnfa/managed-dpapi-part-i-protecteddata)
- Real-world precedent: Signal Desktop stored its database key in plaintext in config.json. It was reported in 2018 and fixed in July 2024 by wrapping the key with Electron `safeStorage` (Keychain, DPAPI, kwallet or libsecret, with a plaintext fallback). Coverage noted that macOS Keychain restricts access per application, but on Windows and Linux an attacker can still get the key — [BleepingComputer](https://www.bleepingcomputer.com/news/security/signal-downplays-encryption-key-flaw-fixes-it-after-x-drama/); [Signal-Desktop PR #6933](https://github.com/signalapp/Signal-Desktop/pull/6933)
- YubiKey firmware 5.7+ PIV supports Ed25519 and X25519 (algorithm IDs E0, E1), plus RSA-3072/4096 — [Yubico 5.7 firmware specifics](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-5.7.html)
- age-plugin-yubikey keeps the secret key inside the YubiKey PIV applet (P-256, in the retired slots). Its identity files hold only a reference. It supports `--pin-policy` and `--touch-policy` at generation, and PIN caching for the `once` PIN policy — [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey)

### Inferences
- Stealing versus using the key:
  - Chatty's scrypt-sealed file already protects well against a stolen, powered-off device, given a strong passphrase.
  - Against resident malware it fails: the passphrase can be keylogged and the unsealed key can be read from process memory.
  - An OS keychain adds convenience, not protection against same-user malware. On macOS, per-app ACLs apply to the `python` binary, not to Chatty itself.
- Hardware option: move the Ed25519 identity key onto a YubiKey 5.7+ (PIV Ed25519) and sign the handshake on the token, with touch-policy=always. Malware then cannot copy the identity key, and every handshake needs a physical touch. This bounds impersonation to sessions the user physically approves and ends it when the key is removed. Costs: a hardware dependency (for example the yubikey-manager/`ykman` or `python-pkcs11` libraries), and only the identity key is protected; ephemeral and ratchet keys stay in Python memory. TPM (tpm2-pytss) and Secure Enclave (macOS only, needs native code signing) are feasible but heavier.
- Stolen device: full-disk encryption plus Chatty's passphrase sealing already cover most of this. Hardware-backed keys add resistance to offline brute force of a weak passphrase.

### Gaps
- I did not verify whether Python libraries such as `yubikey-manager` expose PIV Ed25519 signing, or which versions do.
- No primary source checked for TPM2 or Secure Enclave usability from Python.

## Q3. Memory handling in Python

### Takeaway
Python cannot guarantee that secrets are wiped. `bytes` is immutable, and intermediate copies are created by the interpreter, by `cryptography`'s key objects and by the OS. Realistic mitigations are process-level: disable core dumps and ptrace attach (PR_SET_DUMPABLE), keep secrets in `bytearray` or `memoryview` where the API allows and overwrite them best-effort, rely on encrypted swap or no swap, and keep process lifetime short or re-key. Treat zeroisation as defence in depth, never as a guarantee.

### Cited Findings
- `cryptography` docs: "cryptography does not clear memory by default, as there is no way to clear immutable structures such as `bytes`". Callers can pass mutable types such as `memoryview`. The project rates this risk as medium severity and unlikely — [cryptography: Known security limitations](https://cryptography.io/en/latest/limitations/)
- There is no reliable Python API for clearing strings. `ctypes.memset` on object internals depends on CPython implementation details. `bytearray` can be cleared but is hard to use without converting to `bytes`. `mlock` works on whole pages (munlocking one variable can unlock a neighbour) and has limits. Zeroing does not help once data has moved or been swapped. Memory copied on `fork` must be zeroed before the fork — [Sjoerd Langkemper, "Overwriting memory in Python"](https://www.sjoerdlangkemper.nl/2016/06/09/clearing-memory-in-python/); [zeroize-python](https://github.com/radumarias/zeroize-python)
- `zeroize` (PyPI) is a Rust-backed helper that zeroes `bytearray`/numpy buffers with operations that will not be optimised away, and offers mlock helpers — [zeroize-python](https://github.com/radumarias/zeroize-python)
- Linux Yama:
  - With ptrace_scope=0, a process can attach to any "dumpable" process of the same UID. The docs' example: a compromised Pidgin attaching to Firefox, SSH sessions or GPG agent.
  - ptrace_scope=1 limits attach to descendants.
  - ssh-agent uses `prctl(PR_SET_DUMPABLE, ...)` to stop ptrace attach.
  - [Linux kernel Yama docs](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)

### Inferences
Practical steps for Chatty, each a few lines:
- Call `resource.setrlimit(resource.RLIMIT_CORE, (0, 0))` so crashes do not write keys to disk.
- On Linux, call `prctl(PR_SET_DUMPABLE, 0)` via ctypes. This blocks same-UID ptrace and /proc/<pid>/mem reads by unprivileged malware, and suppresses core dumps.
- Read the passphrase into a `bytearray` (for example by building it from `getpass`, although `getpass` itself returns an immutable `str`) and overwrite it after deriving the scrypt key.
- Drop references to message keys immediately and call `del`.

What these do not stop:
- Malware can still keylog the passphrase, modify Chatty's code (Q4), or use root or ptrace_scope=0 with LD_PRELOAD at start-up.
- `cryptography`'s `Ed25519PrivateKey` and `X25519PrivateKey` hold key material inside OpenSSL, which the Python caller cannot wipe.
- These are honest "limits the window" measures.

### Gaps
- `mlock` limits are OS-configured (RLIMIT_MEMLOCK); the 2662 KB figure in the blog is not authoritative.
- I found no primary doc on whether `cryptography`/OpenSSL wipes EVP_PKEY memory on free (OpenSSL generally uses `OPENSSL_clear_free` for private keys, but I did not verify this here).

## Q4. Supply chain, code integrity, sandboxing, disappearing messages

### Takeaway
Hash-pinned requirements (`pip install --require-hashes`, or lock files with hashes) are the cheapest high-value control. They stop a compromised index or mirror, or a newly released malicious version, from being installed silently. PEP 740 attestations and Sigstore let you prove where Chatty's own releases came from. Sandboxing (firejail, AppArmor, Flatpak) and disappearing messages limit damage after compromise but cannot stop same-user malware that can rewrite the code or the venv.

### Cited Findings
- pip hash-checking mode uses "local hashes, embedded in a requirements.txt file, to protect against remote tampering and network issues".
  - Every requirement, including dependencies, needs a hash; one unhashed requirement lets bad code in.
  - Requirements must be pinned (`==`).
  - `--require-hashes` forces the mode.
  - As of pip 26.2, specifying any hash makes hashes required for all requirements (opt out with `--no-require-hashes`).
  - Avoid `setup.py install`/`easy_install`; use `pip install --no-deps`.
  - [pip: Secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/)
- PyPI attestations (PEP 740) let maintainers and third parties "cryptographically sign for uploaded packages". They are in-toto based and support SLSA Provenance and PyPI Publish predicates, with up to two attestations per file. They can only be produced by Trusted Publishers (GitHub Actions, GitLab CI/CD, Google Cloud, ActiveState). They let downstream users check that a file was attested by a particular identity, such as a specific GitHub Actions workflow — [PyPI docs: Attestations](https://docs.pypi.org/attestations/)
- sigstore-python does keyless OIDC signing (`sigstore sign`) and identity-based verification (`sigstore verify identity --cert-identity ... --cert-oidc-issuer ...`) — [Sigstore Python docs](https://docs.sigstore.dev/language_clients/python/)
- Linux ptrace restrictions (Yama, above) are the OS-level control that separates same-user processes. By default, same-user processes are not isolated from each other — [Yama docs](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)

### Inferences
- Minimal, high-value supply-chain steps:
  - A `requirements.txt` generated with `pip-compile --generate-hashes` (or `uv pip compile --generate-hashes`), installed with `--require-hashes`.
  - A small dependency set (Chatty mostly needs `cryptography`).
  - Signed git tags or releases, or Sigstore signing in CI if Chatty is ever published.
- If Chatty is published to PyPI through GitHub Actions Trusted Publishing, PEP 740 attestations come almost for free.
- Integrity at run time: malware running as the user can edit files in the venv or site-packages. Mitigations:
  - Install Chatty into a root-owned, read-only location (system venv, `pipx` as another user, or a distro package).
  - Or verify a hash manifest at start-up. This is weak, because the checker itself can be patched.
  - Neither helps if malware can also modify the user's shell rc or PATH.
- Sandboxing: firejail or AppArmor profiles can restrict what Chatty can read (a useful stop against other apps reading Chatty's key file only if those other apps are the ones sandboxed). Sandboxing Chatty itself mostly limits a compromised Chatty dependency, not outside malware.
- Damage limitation for stolen or compromised devices:
  - Chatty should not keep message history by default (or keep it encrypted with an expiry). Disappearing or non-persisted messages limit what a later compromise exposes.
  - A terminal CLI has no "screen security" equivalent; the terminal scrollback buffer is outside Chatty's control. Clearing the screen on exit is cosmetic.
  - An identity-key rotation and revocation story (announce a new key, contacts see a key-change warning) limits how long a stolen identity key stays useful.

### Gaps
- I did not verify whether pip (as of 2026) verifies PEP 740 attestations automatically at install time. I believe it did not as of 2025; treat this as unconfirmed.
- No primary source reviewed for Flatpak or firejail effectiveness for CLI tools.

## Q5. Ranking for a small Python CLI (protection per effort)

### Takeaway
Best value first:
1. Hash-pinned dependencies.
2. Process hardening: no core dumps, PR_SET_DUMPABLE, best-effort bytearray wiping.
3. In-session PCS through periodic DH ratchet steps or re-handshake.
4. Minimising persisted state and history, with clear docs on the limits under endpoint compromise.
5. Optional YubiKey-backed identity key with touch policy.

OS keychain integration and heavy sandboxing give little against same-user malware. Post-quantum ratchets are out of scope.

### Cited Findings
Ranking basis:
- The DH ratchet is what gives PCS; a symmetric ratchet alone does not — [Signal Double Ratchet spec](https://signal.org/docs/specifications/doubleratchet/)
- Coarse (hours/days) healing is acceptable practice — [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html)
- Hash-checking stops tampering in transit or at the index — [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/)
- Keychains do not isolate same-user apps on Linux or Windows — [ArchWiki](https://wiki.archlinux.org/title/GNOME/Keyring); [keyring](https://pypi.org/project/keyring/); [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- Python cannot wipe `bytes` — [cryptography limitations](https://cryptography.io/en/latest/limitations/)
- ptrace attach between same-user processes is blocked by PR_SET_DUMPABLE — [Yama](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)
- Hardware keys keep private keys on the device — [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey); [Yubico 5.7](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-5.7.html)

### Inferences
Proposed ranking (my judgement, not from a source):

| # | Measure | Effort | Protects against | Does not help against |
|---|---------|--------|------------------|-----------------------|
| 1 | `--require-hashes` lock file, minimal dependencies | ~1 h | Malicious or compromised package versions, index tampering | Malware already on the machine |
| 2 | `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, bytearray passphrase handling, drop keys promptly | ~1–2 h | Core-dump/swap leaks, casual same-UID memory scraping | Root, keyloggers, code modification |
| 3 | DH ratchet step per round-trip (or timed re-handshake mixing the old root) | ~1–2 days incl. tests | Snapshot compromise of session state (memory disclosure, one-time dump) | Resident malware; identity-key theft |
| 4 | Do not persist plaintext history; optional expiry; key-change warnings and fingerprint re-verification; documented identity-key rotation | ~0.5–1 day | Limits exposure after device theft or later compromise; detects impersonation | Live compromise |
| 5 | Optional YubiKey (PIV Ed25519, fw 5.7+) for identity signing with touch=always | ~2–4 days + hardware | Identity-key exfiltration; silent impersonation | Theft of ephemeral/ratchet keys; live reading of plaintext |
| 6 | OS keychain for the sealing key | ~0.5 day | Convenience; some protection at rest (per-app ACL on macOS) | Same-user malware on Linux/Windows |
| 7 | Sandbox profiles (firejail/AppArmor), read-only install location | Variable | Some tampering and data-access paths | Determined same-user malware |
| 8 | PQ hybrid (ML-KEM in handshake) | Moderate | Future harvest-now-decrypt-later | Endpoint compromise (not relevant) |

- The key message for the report: no client-side measure fully defeats persistent same-user malware. The Signal spec says the same about "compromise... of device integrity". Chatty's realistic goals are to:
  - shrink the window (PCS, short-lived keys, no history);
  - make key theft harder than key use (hardware token);
  - keep its own supply chain clean.

### Gaps
- The effort estimates are my own judgement and are not sourced.
