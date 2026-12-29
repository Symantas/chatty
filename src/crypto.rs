// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Cryptographic core of Chatty.
//!
//! Everything here is built from well-reviewed primitives (the dalek and
//! RustCrypto crates); no cryptographic algorithm is implemented by hand.
//!
//! * Identity keys:   Ed25519 (long-term, used only for signing, and in memory only while you unlock).
//! * Helper keys:     Ed25519, one for each unlock, certified by the identity key for a day. They sign
//!   logins and handshakes.
//! * Key agreement:   X25519 and ML-KEM-768 together, with fresh *ephemeral* keys per
//!   session, signed by the helper key so a man-in-the-middle cannot substitute his
//!   own. Whoever records a chat must break both, so a quantum computer is not enough.
//! * Key derivation:  HKDF-SHA256 for session keys, HMAC-SHA256 for the ratchet,
//!   scrypt (memory-hard) for the passphrase-protected key file.
//! * Encryption:      ChaCha20-Poly1305 (authenticated: tampering is detected).
//!
//! Every secret (private keys, chain keys, message keys, derived passphrase
//! keys) is wiped from memory when it is dropped (`zeroize`), something the
//! Python version of Chatty could not do. The RustCrypto crates wipe their own
//! keys and states too (their `zeroize` features). This is best effort: secrets
//! are kept behind a pointer or in `Zeroizing` so that moving them leaves no
//! copy behind. HMAC and HKDF leave the block they make from the key and what
//! they compute on the way on the stack, and the compiler copies there too: after
//! work with long-lived or one-time keys that part of the stack is wiped
//! (`traceless`), and the large registers are cleared.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::digest::FixedOutput;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::{Zeroize, Zeroizing};

use crate::json::{self, Value};
use crate::locked::Locked;
use crate::vault::RecoveryCode;

pub const KEY_SIZE: usize = 32;
/// The ChaCha20-Poly1305 authentication tag on every ciphertext.
pub const TAG_SIZE: usize = 16;
pub const SIGNATURE_SIZE: usize = 64;
/// An ML-KEM-768 encapsulation key, and what is encapsulated to it (FIPS 203).
pub const KEM_KEY_SIZE: usize = 1184;
pub const KEM_CIPHERTEXT_SIZE: usize = 1088;
const FINGERPRINT_DOMAIN: &[u8] = b"chatty/fingerprint/v1";
const HANDSHAKE_DOMAIN: &[u8] = b"chatty/handshake/v5";
const SESSION_DOMAIN: &[u8] = b"chatty/session/v4";

/// scrypt cost for the identity file, as log2(N): N = 2^17 costs ~128 MiB of memory per guess.
pub const PRODUCTION_SCRYPT_LOG_N: u8 = 17;
pub const SCRYPT_LOG_N_MIN: u8 = 14;
pub const SCRYPT_LOG_N_MAX: u8 = 18;
/// A key file that the passphrase alone opens, as every version up to 0.5.0 wrote it.
const KEYFILE_FORMAT: &str = "chatty-identity-v1";
const KEYFILE_FIELDS: [&str; 6] = ["format", "kdf", "n", "salt", "nonce", "ciphertext"];
/// One that also needs a secret of the computer it is tied to (see `vault`).
const TIED_FORMAT: &str = "chatty-identity-v2";
/// Its fields besides [`KEYFILE_FIELDS`].
const TIED_FIELDS: [&str; 2] = ["device", "recovery"];
const TIED_DOMAIN: &[u8] = b"chatty/keyfile/tied/v2";
const RECOVERY_DOMAIN: &[u8] = b"chatty/keyfile/recovery/v2";
const DEVICE_ID: usize = 16;
/// The nonce, then the sealed secret.
const RECOVERY_SEALED: usize = KEYFILE_NONCE + KEY_SIZE + TAG_SIZE;
/// The sizes a key file is written with; one with any other is refused.
const KEYFILE_SALT: usize = 16;
const KEYFILE_NONCE: usize = 12;
const KEYFILE_SEALED: usize = 32 + TAG_SIZE;

/// Every cryptographic failure (bad signature, tampering, ...).
///
/// A single error type means callers cannot accidentally leak *why*
/// something failed, which could otherwise help an attacker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoError(pub String);

impl CryptoError {
    fn new(text: &str) -> Self {
        CryptoError(text.to_owned())
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CryptoError {}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill_random(&mut out);
    out
}

/// Fill `out` with random bytes from the OS, in place. Without them nothing
/// Chatty does is safe, so if the OS has none to give, Chatty stops.
pub fn fill_random(out: &mut [u8]) {
    getrandom::fill(out).expect("the operating system gives random bytes");
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Equality that takes the same time wherever the inputs differ.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Do something with a secret, and leave no copy of it on the stack. The libraries wipe the values
/// they are done with, but not what a function was given or gave back by value, nor what the compiler put
/// aside. All of that lies just below this function's own frame, and is overwritten there.
/// What `work` returns must keep its secrets behind a pointer.
#[inline(never)]
fn traceless<R>(work: impl FnOnce() -> R) -> R {
    #[inline(never)]
    fn apart<R>(work: impl FnOnce() -> R) -> R {
        work()
    }
    let done = apart(work);
    crate::hardening::scrub_stack();
    done
}

fn sign_with(seed: &Locked<32>, data: &[u8]) -> [u8; SIGNATURE_SIZE] {
    traceless(|| seed.with(|seed| SigningKey::from_bytes(seed).sign(data).to_bytes()))
}

/// A signature of our own that does not hold: a bit was changed while it was made, in memory or in a register. Whoever has
/// it and the right one for the same text could work out the key, so it goes nowhere and Chatty stops.
fn stop_if_wrong(wrong: bool) {
    if wrong {
        crate::integrity::tamper(crate::integrity::Finding::SecretModified);
    }
}

// --- public identities -----------------------------------------------------------

/// Someone's public Ed25519 identity key. Safe to share with anyone.
#[derive(Clone, Copy)]
pub struct PublicIdentity {
    raw: [u8; KEY_SIZE],
    key: VerifyingKey,
}

impl PublicIdentity {
    pub fn from_raw(raw: &[u8]) -> Result<Self, CryptoError> {
        let raw: [u8; KEY_SIZE] = raw.try_into().map_err(|_| CryptoError::new("public identity must be 32 bytes"))?;
        let key = VerifyingKey::from_bytes(&raw).map_err(|_| CryptoError::new("invalid public identity"))?;
        // A small-order key would let anyone forge "its" signatures: no one holds such a key honestly.
        if key.is_weak() {
            return Err(CryptoError::new("invalid public identity"));
        }
        Ok(PublicIdentity { raw, key })
    }

    /// 64 hex characters (either case; whitespace between bytes is ignored, as Python's
    /// `bytes.fromhex` did).
    pub fn from_hex(text: &str) -> Result<Self, CryptoError> {
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let raw = hex::decode(compact).map_err(|_| CryptoError::new("public key must be 64 hex characters"))?;
        if raw.len() != KEY_SIZE {
            return Err(CryptoError::new("public key must be 64 hex characters"));
        }
        Self::from_raw(&raw)
    }

    pub fn raw(&self) -> &[u8; KEY_SIZE] {
        &self.raw
    }

    pub fn hex(&self) -> String {
        hex::encode(self.raw)
    }

    /// Short "safety number" that friends compare in person to rule out a MITM.
    pub fn fingerprint(&self) -> String {
        let mut data = FINGERPRINT_DOMAIN.to_vec();
        data.extend_from_slice(&self.raw);
        let digest = hex::encode(sha256(&data));
        digest.as_bytes()[..32].chunks(4).map(|chunk| std::str::from_utf8(chunk).expect("hex is ASCII")).collect::<Vec<_>>().join(" ")
    }

    pub fn verify(&self, signature: &[u8], data: &[u8]) -> Result<(), CryptoError> {
        let signature = Signature::from_slice(signature).map_err(|_| CryptoError::new("invalid signature"))?;
        // Strict verification: no malleable or small-order shortcuts.
        self.key.verify_strict(data, &signature).map_err(|_| CryptoError::new("invalid signature"))
    }
}

impl PartialEq for PublicIdentity {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.raw, &other.raw)
    }
}

impl Eq for PublicIdentity {}

impl Hash for PublicIdentity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicIdentity({:?})", self.fingerprint())
    }
}

// --- your own identity -------------------------------------------------------------

/// Your own long-term identity. The private half never leaves this object
/// except in passphrase-encrypted form, and is wiped from memory when dropped.
///
/// Its 32-byte seed lives in guarded memory (`Locked`): on a page of its own,
/// locked in RAM, unreadable except while signing, and checked for tampering
/// on every use. The signing key is rebuilt from it for each signature and
/// wiped straight after; Chatty signs only a few times a session.
pub struct Identity {
    seed: Locked<32>,
    public: PublicIdentity,
}

impl Identity {
    fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Result<Self, CryptoError> {
        let key = Box::new(SigningKey::from_bytes(seed));
        let public = PublicIdentity::from_raw(key.verifying_key().as_bytes())?;
        let seed = Locked::new(|slot| slot.copy_from_slice(key.as_bytes()));
        Ok(Identity { seed, public })
    }

    pub fn generate() -> Self {
        traceless(|| loop {
            // A weak public key from a random seed is astronomically unlikely; never accept one.
            // A random 32-byte seed, exactly as ed25519's own key generation makes one.
            let mut seed = Zeroizing::new([0u8; 32]);
            fill_random(seed.as_mut_slice());
            if let Ok(identity) = Self::from_seed(&seed) {
                return identity;
            }
        })
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    pub fn sign(&self, data: &[u8]) -> [u8; SIGNATURE_SIZE] {
        let signature = sign_with(&self.seed, data);
        stop_if_wrong(self.public.verify(&signature, data).is_err());
        signature
    }

    /// Seal the private key under a passphrase.
    ///
    /// scrypt is *memory-hard*: every guess costs an attacker ~128 MiB of RAM
    /// and a noticeable fraction of a second, which makes brute-forcing a
    /// stolen key file far more expensive than with plain PBKDF2.
    pub fn export_encrypted(&self, passphrase: &[u8], log_n: u8) -> Result<Vec<u8>, CryptoError> {
        self.export(passphrase, None, log_n)
    }

    /// Seal the private key under a passphrase, and under `device` if there is
    /// one: then both are needed to open it, so a copy of the file cannot even
    /// be guessed at without the device's secret.
    pub fn export(&self, passphrase: &[u8], device: Option<&DeviceKey>, log_n: u8) -> Result<Vec<u8>, CryptoError> {
        traceless(|| self.export_here(passphrase, device, log_n))
    }

    fn export_here(&self, passphrase: &[u8], device: Option<&DeviceKey>, log_n: u8) -> Result<Vec<u8>, CryptoError> {
        if passphrase.is_empty() {
            return Err(CryptoError::new("a passphrase is required"));
        }
        if !(SCRYPT_LOG_N_MIN..=SCRYPT_LOG_N_MAX).contains(&log_n) {
            return Err(CryptoError::new("unsafe scrypt cost"));
        }
        let mut file = KeyFile {
            log_n,
            salt: random_bytes(),
            nonce: random_bytes(),
            sealed: [0; KEYFILE_SEALED],
            tie: device.map(|device| device.tie.clone()),
        };
        let key = file.key(passphrase, device.map(|device| &device.secret))?;
        let seed = Zeroizing::new(self.seed.with(|seed| *seed));
        let sealed = ChaCha20Poly1305::new((&*key).into())
            .encrypt((&file.nonce).into(), Payload { msg: seed.as_slice(), aad: &file.header() })
            .map_err(|_| CryptoError::new("cannot seal the key"))?;
        file.sealed = sealed.as_slice().try_into().map_err(|_| CryptoError::new("cannot seal the key"))?;
        file.encode()
    }

    /// Open a key file that needs only its passphrase.
    pub fn import_encrypted(blob: &[u8], passphrase: &[u8]) -> Result<Self, CryptoError> {
        KeyFile::parse(blob)?.open(passphrase, None)
    }
}

// --- the key file ----------------------------------------------------------------------

/// The random secret that a computer keeps for a key file tied to it.
pub type DeviceSecret = Zeroizing<[u8; KEY_SIZE]>;

/// What a key file says about the computer it is tied to. None of it is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tie {
    /// Names the secret where the computer keeps it: random, so it says nothing about you.
    id: [u8; DEVICE_ID],
    /// The secret, sealed under the recovery code.
    recovery: [u8; RECOVERY_SEALED],
}

impl Tie {
    pub fn name(&self) -> String {
        hex::encode(self.id)
    }

    /// The key from a recovery code: it has 128 random bits, so it needs no scrypt.
    fn recovery_key(&self, code: &RecoveryCode) -> Zeroizing<[u8; KEY_SIZE]> {
        let mut key = Zeroizing::new([0u8; KEY_SIZE]);
        Hkdf::<Sha256>::new(Some(&self.id), code.secret()).expand(RECOVERY_DOMAIN, key.as_mut()).expect("32 bytes is a valid HKDF length");
        key
    }

    fn recovery_header(&self) -> Vec<u8> {
        [RECOVERY_DOMAIN, &self.id].concat()
    }
}

/// A [`Tie`] together with its secret: what a key file is tied with.
pub struct DeviceKey {
    tie: Tie,
    secret: DeviceSecret,
}

impl DeviceKey {
    /// A new secret, which `code` brings back.
    pub fn generate(code: &RecoveryCode) -> Result<DeviceKey, CryptoError> {
        let mut secret = Zeroizing::new([0u8; KEY_SIZE]);
        fill_random(secret.as_mut_slice());
        let mut tie = Tie { id: random_bytes(), recovery: [0; RECOVERY_SEALED] };
        let nonce: [u8; KEYFILE_NONCE] = random_bytes();
        let sealed = ChaCha20Poly1305::new((&*tie.recovery_key(code)).into())
            .encrypt((&nonce).into(), Payload { msg: secret.as_slice(), aad: &tie.recovery_header() })
            .map_err(|_| CryptoError::new("cannot seal the device's secret"))?;
        tie.recovery[..KEYFILE_NONCE].copy_from_slice(&nonce);
        tie.recovery[KEYFILE_NONCE..].copy_from_slice(&sealed);
        Ok(DeviceKey { tie, secret })
    }

    /// The secret as the computer kept it. A wrong one opens nothing.
    pub fn new(tie: Tie, secret: DeviceSecret) -> DeviceKey {
        DeviceKey { tie, secret }
    }

    /// The secret that `code` brings back, if it is the code of this `tie`.
    pub fn recover(tie: &Tie, code: &RecoveryCode) -> Result<DeviceKey, CryptoError> {
        let (nonce, sealed) = tie.recovery.split_first_chunk::<KEYFILE_NONCE>().expect("it is longer");
        let opened = ChaCha20Poly1305::new((&*tie.recovery_key(code)).into())
            .decrypt(nonce.into(), Payload { msg: sealed, aad: &tie.recovery_header() })
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::new("this recovery code is not the one for this key file"))?;
        let mut secret = Zeroizing::new([0u8; KEY_SIZE]);
        secret.copy_from_slice(&opened);
        Ok(DeviceKey { tie: tie.clone(), secret })
    }

    pub fn name(&self) -> String {
        self.tie.name()
    }

    pub fn secret(&self) -> &DeviceSecret {
        &self.secret
    }
}

/// A key file, read but not opened.
pub struct KeyFile {
    log_n: u8,
    salt: [u8; KEYFILE_SALT],
    nonce: [u8; KEYFILE_NONCE],
    sealed: [u8; KEYFILE_SEALED],
    tie: Option<Tie>,
}

impl KeyFile {
    pub fn parse(blob: &[u8]) -> Result<KeyFile, CryptoError> {
        Self::try_parse(blob).ok_or_else(Self::refused)
    }

    /// The same words whatever was wrong, as for every failure here.
    fn refused() -> CryptoError {
        CryptoError::new("wrong passphrase or corrupted key file")
    }

    fn try_parse(blob: &[u8]) -> Option<KeyFile> {
        let data = json::parse(blob).ok()?;
        let tied = match data.get("format")?.as_str()? {
            KEYFILE_FORMAT => false,
            TIED_FORMAT => true,
            _ => return None,
        };
        let members = data.as_object()?;
        let known = |key: &str| KEYFILE_FIELDS.contains(&key) || (tied && TIED_FIELDS.contains(&key));
        // (json refuses a key that is there twice)
        let count = KEYFILE_FIELDS.len() + if tied { TIED_FIELDS.len() } else { 0 };
        if members.len() != count || !members.iter().all(|(key, _)| known(key)) || data.get("kdf")?.as_str()? != "scrypt" {
            return None;
        }
        // Bounded, so a crafted file can neither weaken nor exhaust memory.
        let Some(Value::Int(n)) = data.get("n") else { return None };
        let log_n = (SCRYPT_LOG_N_MIN..=SCRYPT_LOG_N_MAX).find(|&l| 1i128 << l == *n)?;
        // Exactly the sizes the writer makes: a short salt would weaken the file, and nothing else is ours.
        fn field<const N: usize>(data: &Value, name: &str) -> Option<[u8; N]> {
            B64.decode(data.get(name)?.as_str()?).ok()?.try_into().ok()
        }
        let tie = if tied { Some(Tie { id: field(&data, "device")?, recovery: field(&data, "recovery")? }) } else { None };
        Some(KeyFile { log_n, salt: field(&data, "salt")?, nonce: field(&data, "nonce")?, sealed: field(&data, "ciphertext")?, tie })
    }

    fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        let bytes = |bytes: &[u8]| Value::str(B64.encode(bytes));
        let mut fields = vec![
            ("format", Value::str(if self.tie.is_some() { TIED_FORMAT } else { KEYFILE_FORMAT })),
            ("kdf", Value::str("scrypt")),
            ("n", Value::int(1u64 << self.log_n)),
            ("salt", bytes(&self.salt)),
            ("nonce", bytes(&self.nonce)),
            ("ciphertext", bytes(&self.sealed)),
        ];
        if let Some(tie) = &self.tie {
            fields.extend([("device", bytes(&tie.id)), ("recovery", bytes(&tie.recovery))]);
        }
        Ok(json::dumps_pretty(&Value::object(fields)).map_err(|e| CryptoError(e.0))?.into_bytes())
    }

    /// The computer that this file is tied to. None: the passphrase alone opens it.
    pub fn tie(&self) -> Option<&Tie> {
        self.tie.as_ref()
    }

    /// `secret` is the one of [`KeyFile::tie`], if the file has one.
    pub fn open(&self, passphrase: &[u8], secret: Option<&DeviceSecret>) -> Result<Identity, CryptoError> {
        traceless(|| self.open_here(passphrase, secret))
    }

    fn open_here(&self, passphrase: &[u8], secret: Option<&DeviceSecret>) -> Result<Identity, CryptoError> {
        if self.tie.is_some() != secret.is_some() {
            return Err(Self::refused());
        }
        let key = self.key(passphrase, secret).map_err(|_| Self::refused())?;
        let seed = ChaCha20Poly1305::new((&*key).into())
            .decrypt((&self.nonce).into(), Payload { msg: &self.sealed, aad: &self.header() })
            .map(Zeroizing::new)
            .map_err(|_| Self::refused())?;
        let mut exact = Zeroizing::new([0u8; 32]);
        if seed.len() != exact.len() {
            return Err(Self::refused());
        }
        exact.copy_from_slice(&seed);
        Identity::from_seed(&exact).map_err(|_| Self::refused())
    }

    /// What seals the private key: scrypt's key from the passphrase, mixed with the secret if there is one.
    fn key(&self, passphrase: &[u8], secret: Option<&DeviceSecret>) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
        let from_passphrase = passphrase_key(passphrase, &self.salt, self.log_n)?;
        let Some(secret) = secret else { return Ok(from_passphrase) };
        let both = Zeroizing::new([from_passphrase.as_slice(), secret.as_slice()].concat());
        let mut key = Zeroizing::new([0u8; KEY_SIZE]);
        Hkdf::<Sha256>::new(None, &both).expand(TIED_DOMAIN, key.as_mut()).expect("32 bytes is a valid HKDF length");
        Ok(key)
    }

    /// Authenticated along with the key, so the parameters cannot be swapped,
    /// nor the part that the recovery code opens be damaged unnoticed.
    fn header(&self) -> Vec<u8> {
        let n = 1u64 << self.log_n;
        match &self.tie {
            None => format!("{KEYFILE_FORMAT}/scrypt/{n}").into_bytes(),
            Some(tie) => [format!("{TIED_FORMAT}/scrypt/{n}/").as_bytes(), &tie.id, &tie.recovery].concat(),
        }
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({:?})", self.public.fingerprint())
    }
}

fn passphrase_key(passphrase: &[u8], salt: &[u8], log_n: u8) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::new("a passphrase is required"));
    }
    let params = scrypt::Params::new(log_n, 8, 1).map_err(|_| CryptoError::new("unsafe scrypt cost"))?;
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    scrypt::scrypt(passphrase, salt, &params, key.as_mut()).map_err(|_| CryptoError::new("key derivation failed"))?;
    Ok(key)
}

// --- the helper key ----------------------------------------------------------------

/// How long a helper key counts, at least: it is made at each unlock, so you type your passphrase once a day.
const HELPER_HOURS: u64 = 24;
const HOUR: u64 = 3600;
/// The longest that a certificate may be valid: its start is rounded down to the hour.
const LONGEST: u64 = (HELPER_HOURS + 1) * HOUR;
/// A friend's clock may be so much ahead of ours. (One that is behind needs no allowance: a certificate
/// counts from before it was made. None is made at its end, or a stolen key would work for longer.)
const CLOCK_ERROR: u64 = 10 * 60;
const HELPER_VERSION: u8 = 1;
const HELPER_DOMAIN: &[u8] = b"chatty/helper-key/v1";
/// A [`Certificate`] in bytes.
pub const CERTIFICATE_SIZE: usize = 1 + KEY_SIZE + 8 + 8 + SIGNATURE_SIZE;

/// What an identity key says about a helper key: that it signs logins and handshakes in its place, and for
/// how long. Whose it is goes into what is signed, but is not told: whoever checks it has to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate([u8; CERTIFICATE_SIZE]);

impl Certificate {
    fn new(identity: &Identity, helper: &[u8; KEY_SIZE], from: u64, until: u64) -> Certificate {
        let mut all = [0; CERTIFICATE_SIZE];
        let (said, signature) = all.split_at_mut(CERTIFICATE_SIZE - SIGNATURE_SIZE);
        said.copy_from_slice(&[&[HELPER_VERSION], helper.as_slice(), &from.to_be_bytes(), &until.to_be_bytes()].concat());
        signature.copy_from_slice(&identity.sign(&Self::payload(identity.public(), said)));
        Certificate(all)
    }

    fn payload(identity: &PublicIdentity, said: &[u8]) -> Vec<u8> {
        [HELPER_DOMAIN, identity.raw(), said].concat()
    }

    /// Any bytes: they are looked at by [`Proof::check`], which needs to know whose they should be.
    pub fn from_bytes(bytes: [u8; CERTIFICATE_SIZE]) -> Certificate {
        Certificate(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; CERTIFICATE_SIZE] {
        &self.0
    }

    /// Since when it counts, and until when: seconds since 1970.
    fn times(&self) -> (u64, u64) {
        let at = |start: usize| u64::from_be_bytes(*self.0[start..].first_chunk().expect("it is longer"));
        (at(1 + KEY_SIZE), at(1 + KEY_SIZE + 8))
    }

    /// The helper key, if `identity` signed this for it, and it counts at `now`.
    fn helper_of(&self, identity: &PublicIdentity, now: u64) -> Result<VerifyingKey, ProofError> {
        let (said, signature) = self.0.split_at(CERTIFICATE_SIZE - SIGNATURE_SIZE);
        identity.verify(signature, &Self::payload(identity, said)).map_err(|_| ProofError::Invalid)?;
        let (from, until) = self.times();
        // Even their own identity key gives nobody a helper key that counts for longer, or that tells more of the time.
        let ours = said[0] == HELPER_VERSION && from % HOUR == 0 && until % HOUR == 0;
        if !ours || until.checked_sub(from).is_none_or(|long| long == 0 || long > LONGEST) {
            return Err(ProofError::Invalid);
        }
        let key = PublicIdentity::from_raw(&said[1..=KEY_SIZE]).map_err(|_| ProofError::Invalid)?.key;
        if now.saturating_add(CLOCK_ERROR) < from || now >= until {
            return Err(ProofError::Clock);
        }
        Ok(key)
    }
}

/// Why a [`Proof`] does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    /// Not signed by them, or not this.
    Invalid,
    /// Their helper key does not count at this time: a clock is wrong, or it is an old message played back.
    Clock,
}

/// A signature by a helper key, with the certificate that says whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof {
    pub certificate: Certificate,
    pub signature: [u8; SIGNATURE_SIZE],
}

impl Proof {
    /// Whether `identity` signed this through a helper key that counts at `now`. The certificate is checked first,
    /// then its time, then the signature. `payload` is given the certificate, which has to be in what is signed.
    pub fn check(
        &self,
        identity: &PublicIdentity,
        now: SystemTime,
        payload: impl FnOnce(&Certificate) -> Vec<u8>,
    ) -> Result<(), ProofError> {
        let helper = self.certificate.helper_of(identity, seconds(now))?;
        let signature = Signature::from_bytes(&self.signature);
        helper.verify_strict(&payload(&self.certificate), &signature).map_err(|_| ProofError::Invalid)
    }

    /// When the helper key runs out. (Of a proof that was checked: anyone can write anything into another.)
    pub fn expires(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.certificate.times().1.min(u64::MAX / 4))
    }

    /// Only a place for one that is made next.
    fn none() -> Proof {
        Proof { certificate: Certificate([0; CERTIFICATE_SIZE]), signature: [0; SIGNATURE_SIZE] }
    }
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// What time it is. Tests have one of their own.
pub type Clock = fn() -> SystemTime;

/// What a helper key opened, a login or a session, ends this long after the key has run out. A new key may take over
/// only as the old one ends (see [`Signer`]), and a friend's clock may be ahead: until then it is renewed with the new one.
pub const LEFT_OPEN: Duration = Duration::from_secs(CLOCK_ERROR);
/// From this long before a helper key runs out, what it opened is renewed, if there is a new one.
const RENEWED_FROM: Duration = Duration::from_secs(HOUR);

/// When a helper key runs out, by both clocks: the one that can be set, and the one that nobody sets.
#[derive(Clone, Copy, Debug)]
struct RunsOut {
    at: SystemTime,
    by: Instant,
}

impl RunsOut {
    fn of(proof: &Proof, now: SystemTime) -> RunsOut {
        let at = proof.expires();
        let left = at.duration_since(now).unwrap_or_default().min(Duration::from_secs(LONGEST + CLOCK_ERROR));
        RunsOut { at, by: Instant::now() + left }
    }
}

/// Until when a login or a session lasts: no longer than the helper keys of both that opened it, or renewed it since.
/// Or whoever stole one would only have to keep a connection open.
#[derive(Clone, Copy, Debug)]
pub struct Lasts {
    ours: RunsOut,
    theirs: RunsOut,
}

impl Lasts {
    /// Both proofs were checked, or made, at `now`.
    pub fn new(ours: &Proof, theirs: &Proof, now: SystemTime) -> Lasts {
        Lasts { ours: RunsOut::of(ours, now), theirs: RunsOut::of(theirs, now) }
    }

    pub fn is_over(&self, now: SystemTime) -> bool {
        self.is_over_by(now, Instant::now())
    }

    fn is_over_by(&self, now: SystemTime, by: Instant) -> bool {
        [self.ours, self.theirs].iter().any(|end| now >= end.at + LEFT_OPEN || by >= end.by + LEFT_OPEN)
    }

    /// Whether our helper key runs out soon, or has: a newer one should renew it.
    pub fn ends_soon(&self, now: SystemTime) -> bool {
        now + RENEWED_FROM >= self.ours.at
    }

    /// Whether to renew it now with a helper key of ours that runs out at `expires`.
    pub fn is_due(&self, expires: SystemTime, now: SystemTime) -> bool {
        expires > self.ours.at && self.ends_soon(now)
    }

    /// Our helper key ran out already: it is high time.
    pub fn is_late(&self, now: SystemTime) -> bool {
        now >= self.ours.at
    }

    /// We signed with a newer helper key.
    pub fn renew_ours(&mut self, proof: &Proof, now: SystemTime) {
        Self::renew(&mut self.ours, proof, now);
    }

    /// They did, and it was checked.
    pub fn renew_theirs(&mut self, proof: &Proof, now: SystemTime) {
        Self::renew(&mut self.theirs, proof, now);
    }

    fn renew(end: &mut RunsOut, proof: &Proof, now: SystemTime) {
        if proof.expires() > end.at {
            *end = RunsOut::of(proof, now);
        }
    }
}

/// The helper key has run out: nothing is signed until the next unlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expired;

impl fmt::Display for Expired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("your passphrase is needed again: that is so once a day")
    }
}

impl std::error::Error for Expired {}

/// A fresh key that signs logins and handshakes in place of the identity key, for a day. So the identity key
/// is needed only for the moment of an unlock, and whoever steals this one from memory has it for no longer than that.
pub struct Helper {
    /// Guarded as the identity's.
    seed: Locked<32>,
    identity: PublicIdentity,
    certificate: Certificate,
    /// By the clock that nobody sets.
    made: Instant,
    /// From then to the next full hour.
    to_the_hour: Duration,
}

impl Helper {
    pub fn new(identity: &Identity, now: SystemTime) -> Helper {
        let seed = Locked::new(|slot| fill_random(slot));
        let public = traceless(|| seed.with(|seed| SigningKey::from_bytes(seed).verifying_key().to_bytes()));
        let from = seconds(now) / HOUR * HOUR;
        let certificate = Certificate::new(identity, &public, from, from.saturating_add(LONGEST));
        let to_the_hour = Duration::from_secs(HOUR - seconds(now) % HOUR);
        Helper { seed, identity: *identity.public(), certificate, made: Instant::now(), to_the_hour }
    }

    pub fn expires(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.certificate.times().1)
    }

    /// Whether it may still sign. A clock that was just set right may be a little behind, as a friend's may. One that
    /// was set back gives it no more time, but for what the computer sleeps where that clock stands still meanwhile:
    /// friends refuse it then by their own clocks.
    pub fn counts(&self, now: SystemTime) -> bool {
        let ((from, until), now) = (self.certificate.times(), seconds(now));
        now.saturating_add(CLOCK_ERROR) >= from && now < until && self.made.elapsed() < Duration::from_secs(LONGEST)
    }

    /// Whether a full hour has come since it was made.
    fn hour_is_over(&self, now: SystemTime) -> bool {
        seconds(now) >= self.certificate.times().0.saturating_add(HOUR) || self.made.elapsed() >= self.to_the_hour
    }

    /// Sign what `payload` makes of the certificate.
    fn sign_at(&self, now: SystemTime, payload: impl FnOnce(&Certificate) -> Vec<u8>) -> Result<Proof, Expired> {
        if !self.counts(now) {
            return Err(Expired);
        }
        let payload = payload(&self.certificate);
        let proof = Proof { certificate: self.certificate, signature: sign_with(&self.seed, &payload) };
        stop_if_wrong(proof.check(&self.identity, now, |_| payload) == Err(ProofError::Invalid));
        Ok(proof)
    }
}

impl fmt::Debug for Helper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Helper(for {:?})", self.identity.fingerprint())
    }
}

/// What a running chat signs with: a helper key, and from the full hour after an unlock on the new one.
/// Friends see which key signs, so one that changed at once would tell them when you unlocked.
#[derive(Debug)]
pub struct Signer {
    public: PublicIdentity,
    keys: Mutex<Keys>,
    clock: Clock,
}

#[derive(Debug)]
struct Keys {
    /// Whoever is signing now keeps it for that long; then it is wiped.
    now: Arc<Helper>,
    /// Of the last unlock, until its turn comes.
    next: Option<Arc<Helper>>,
}

impl Signer {
    pub fn new(helper: Helper) -> Signer {
        Self::with_clock(helper, SystemTime::now)
    }

    /// For tests: one that goes by this clock.
    #[doc(hidden)]
    pub fn with_clock(helper: Helper, clock: Clock) -> Signer {
        Signer { public: helper.identity, keys: Mutex::new(Keys { now: Arc::new(helper), next: None }), clock }
    }

    /// The time it goes by.
    pub fn now(&self) -> SystemTime {
        (self.clock)()
    }

    /// For tests: someone new, whose identity key nobody has.
    #[doc(hidden)]
    pub fn generate() -> Signer {
        Self::new(Helper::new(&Identity::generate(), SystemTime::now()))
    }

    /// Sign with this one from the next full hour on, or from now on if the last one no longer counts. The last one
    /// is wiped then. Handshakes under way go on: each message of one says itself which key signed it.
    pub fn renew(&self, helper: Helper) -> Result<(), CryptoError> {
        if helper.identity != self.public {
            return Err(CryptoError::new("this helper key is for someone else"));
        }
        self.keys().next = Some(Arc::new(helper));
        self.at(self.now());
        Ok(())
    }

    fn keys(&self) -> std::sync::MutexGuard<'_, Keys> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The helper key to sign with at `now`. If it is the turn of the last unlock's, the one before is wiped.
    fn at(&self, now: SystemTime) -> Arc<Helper> {
        let mut keys = self.keys();
        let over = !keys.now.counts(now);
        if let Some(next) = keys.next.take_if(|next| over || next.hour_is_over(now)) {
            keys.now = next;
        }
        keys.now.clone()
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    /// When the helper key runs out that signs now.
    pub fn signs_until(&self) -> SystemTime {
        self.at(self.now()).expires()
    }

    /// When your passphrase is needed again.
    pub fn expires(&self) -> SystemTime {
        let keys = self.keys();
        keys.next.as_ref().unwrap_or(&keys.now).expires()
    }

    /// Whether anything can be signed. A chat asks this every few seconds, so a helper key whose time is over is
    /// wiped also if nothing is signed.
    pub fn counts(&self, now: SystemTime) -> bool {
        self.at(now).counts(now)
    }

    /// Sign what `payload` makes of the certificate, which has to be in it.
    pub fn sign(&self, payload: impl FnOnce(&Certificate) -> Vec<u8>) -> Result<Proof, Expired> {
        let now = self.now();
        self.at(now).sign_at(now, payload)
    }
}

// --- the handshake ------------------------------------------------------------------

/// The three messages of a handshake, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// The initiator's fresh keys.
    Init,
    /// The responder's fresh key and encapsulated secret, answering the initiator's.
    Reply,
    /// The initiator signs the responder's answer back: it is live, not a replay.
    Confirm,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::Init => "init",
            Stage::Reply => "reply",
            Stage::Confirm => "confirm",
        }
    }

    pub fn from_name(name: &str) -> Option<Stage> {
        [Stage::Init, Stage::Reply, Stage::Confirm].into_iter().find(|stage| stage.name() == name)
    }

    fn byte(self) -> u8 {
        match self {
            Stage::Init => b'I',
            Stage::Reply => b'R',
            Stage::Confirm => b'C',
        }
    }
}

/// Where a handshake happens and between whom, as one side sees it. All of
/// it is signed, so a handshake made on one relay, for other usernames, or
/// by another version of the protocol is refused everywhere else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    /// The protocol version both sides speak.
    pub version: u64,
    /// The relay's name, as checked at login.
    pub relay: String,
    pub own_name: String,
    pub peer_name: String,
}

impl Context {
    /// The same handshake as the peer sees it.
    fn reversed(&self) -> Context {
        Context { own_name: self.peer_name.clone(), peer_name: self.own_name.clone(), ..self.clone() }
    }
}

/// Starts a handshake (from the initiator).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Init {
    pub ephemeral: [u8; KEY_SIZE],
    /// The initiator's fresh ML-KEM encapsulation key.
    pub kem_key: Box<[u8; KEM_KEY_SIZE]>,
    pub proof: Proof,
}

impl Init {
    /// Names this Init's keys in the messages that follow.
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[HANDSHAKE_DOMAIN, &[Stage::Init.byte()], &self.ephemeral, self.kem_key.as_slice()].concat())
    }
}

/// Answers an [`Init`] (from the responder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub ephemeral: [u8; KEY_SIZE],
    /// The responder's ML-KEM secret, encapsulated to the initiator's key.
    pub kem_ciphertext: Box<[u8; KEM_CIPHERTEXT_SIZE]>,
    /// [`Init::hash`] of the Init this answers.
    pub answers: [u8; 32],
    pub proof: Proof,
}

impl Reply {
    /// Names this Reply, and the Init it answers.
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[HANDSHAKE_DOMAIN, &[Stage::Reply.byte()], &self.answers, &self.ephemeral, self.kem_ciphertext.as_slice()].concat())
    }
}

/// Ends a handshake (from the initiator).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirm {
    /// [`Init::hash`] of the initiator's own Init.
    pub init: [u8; 32],
    /// [`Reply::hash`] of the Reply this answers.
    pub answers: [u8; 32],
    pub proof: Proof,
}

/// Any one message of a handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Init(Init),
    Reply(Reply),
    Confirm(Confirm),
}

impl Step {
    pub fn stage(&self) -> Stage {
        match self {
            Step::Init(_) => Stage::Init,
            Step::Reply(_) => Stage::Reply,
            Step::Confirm(_) => Stage::Confirm,
        }
    }

    pub fn proof(&self) -> &Proof {
        match self {
            Step::Init(init) => &init.proof,
            Step::Reply(reply) => &reply.proof,
            Step::Confirm(confirm) => &confirm.proof,
        }
    }

    /// The bytes its sender signs with the helper key of `by`; `context` is the sender's view (`own_name` is the sender).
    pub fn payload(&self, context: &Context, sender: &PublicIdentity, recipient: &PublicIdentity, by: &Certificate) -> Vec<u8> {
        match self {
            Step::Init(init) => init.payload(context, sender, recipient, by),
            Step::Reply(reply) => reply.payload(context, sender, recipient, by),
            Step::Confirm(confirm) => confirm.payload(context, sender, recipient, by),
        }
    }
}

impl Init {
    fn payload(&self, context: &Context, sender: &PublicIdentity, recipient: &PublicIdentity, by: &Certificate) -> Vec<u8> {
        handshake_payload(Stage::Init, context, sender, recipient, by, &[&self.ephemeral, self.kem_key.as_slice()])
    }
}

impl Reply {
    fn payload(&self, context: &Context, sender: &PublicIdentity, recipient: &PublicIdentity, by: &Certificate) -> Vec<u8> {
        let parts: [&[u8]; 3] = [&self.answers, &self.ephemeral, self.kem_ciphertext.as_slice()];
        handshake_payload(Stage::Reply, context, sender, recipient, by, &parts)
    }
}

impl Confirm {
    fn payload(&self, context: &Context, sender: &PublicIdentity, recipient: &PublicIdentity, by: &Certificate) -> Vec<u8> {
        handshake_payload(Stage::Confirm, context, sender, recipient, by, &[&self.init, &self.answers])
    }
}

/// Why a handshake message was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    /// Not signed by the peer for this handshake: forged, tampered with, or
    /// meant for someone (or somewhere) else.
    Invalid,
    /// Genuinely the peer's, but it answers an older handshake of ours: late
    /// or replayed. Harmless.
    Stale,
    /// This handshake was already completed.
    Used,
    /// The peer's, but their helper key does not count at this time: their clock or ours is
    /// wrong, or an old message is played back.
    Clock,
    /// Our own helper key has run out.
    Expired,
}

impl From<ProofError> for HandshakeError {
    fn from(e: ProofError) -> HandshakeError {
        match e {
            ProofError::Invalid => HandshakeError::Invalid,
            ProofError::Clock => HandshakeError::Clock,
        }
    }
}

impl From<Expired> for HandshakeError {
    fn from(_: Expired) -> HandshakeError {
        HandshakeError::Expired
    }
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HandshakeError::Invalid => "invalid handshake",
            HandshakeError::Stale => "a handshake that answers an older one",
            HandshakeError::Used => "handshake already completed",
            HandshakeError::Clock => "a handshake signed for another time",
            HandshakeError::Expired => return Expired.fmt(f),
        })
    }
}

impl std::error::Error for HandshakeError {}

/// The bytes the sender of a handshake message signs.
///
/// domain, stage, version, then the relay and both usernames (each
/// length-prefixed, so no two different lists give the same bytes), both
/// identity keys, the certificate of the helper key that signs, and `parts`: what the message itself says, each of a size
/// that the stage fixes. `context` is the sender's view (`own_name` is the sender).
fn handshake_payload(
    stage: Stage,
    context: &Context,
    sender: &PublicIdentity,
    recipient: &PublicIdentity,
    by: &Certificate,
    parts: &[&[u8]],
) -> Vec<u8> {
    let mut out = HANDSHAKE_DOMAIN.to_vec();
    out.push(stage.byte());
    push_context(&mut out, context, sender, recipient);
    out.extend_from_slice(by.as_bytes());
    parts.iter().for_each(|part| out.extend_from_slice(part));
    out
}

fn push_context(out: &mut Vec<u8>, context: &Context, sender: &PublicIdentity, recipient: &PublicIdentity) {
    out.extend_from_slice(&context.version.to_be_bytes());
    for text in [&context.relay, &context.own_name, &context.peer_name] {
        push_prefixed(out, text.as_bytes());
    }
    out.extend_from_slice(sender.raw());
    out.extend_from_slice(recipient.raw());
}

pub(crate) fn push_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    out.extend_from_slice(data);
}

/// Everything both sides agreed on, from the initiator's point of view.
struct Transcript<'a> {
    context: Context,
    initiator: PublicIdentity,
    responder: PublicIdentity,
    init: &'a Offered,
    reply: &'a Reply,
}

/// What an [`Init`] offered, without its signature.
#[derive(Clone)]
struct Offered {
    ephemeral: [u8; KEY_SIZE],
    kem_key: Box<[u8; KEM_KEY_SIZE]>,
    hash: [u8; 32],
}

impl From<&Init> for Offered {
    fn from(init: &Init) -> Offered {
        Offered { ephemeral: init.ephemeral, kem_key: init.kem_key.clone(), hash: init.hash() }
    }
}

impl Transcript<'_> {
    fn hash(&self) -> [u8; 32] {
        let mut data = SESSION_DOMAIN.to_vec();
        push_context(&mut data, &self.context, &self.initiator, &self.responder);
        let parts: [&[u8]; 4] =
            [&self.init.ephemeral, self.init.kem_key.as_slice(), &self.reply.ephemeral, self.reply.kem_ciphertext.as_slice()];
        parts.iter().for_each(|part| data.extend_from_slice(part));
        sha256(&data)
    }

    /// Both directions' keys, bound to everything in the transcript.
    fn session(&self, kem: &[u8], shared: &[u8; KEY_SIZE], initiator: bool) -> Result<Session, HandshakeError> {
        if constant_time_eq(shared, &[0; KEY_SIZE]) {
            return Err(HandshakeError::Invalid); // a low-order point
        }
        let okm = session_keys(&self.hash(), kem, shared)?;
        let mut to_responder = Zeroizing::new([0u8; KEY_SIZE]);
        let mut to_initiator = Zeroizing::new([0u8; KEY_SIZE]);
        to_responder.copy_from_slice(&okm[..KEY_SIZE]);
        to_initiator.copy_from_slice(&okm[KEY_SIZE..]);
        Ok(if initiator { Session::new(to_responder, to_initiator) } else { Session::new(to_initiator, to_responder) })
    }
}

/// The keys from both shared secrets: unknown to anyone who lacks either one.
fn session_keys(transcript: &[u8; 32], kem: &[u8], x25519: &[u8; 32]) -> Result<Zeroizing<[u8; 2 * KEY_SIZE]>, HandshakeError> {
    let mut both = Zeroizing::new([0u8; 2 * KEY_SIZE]);
    if kem.len() != KEY_SIZE {
        return Err(HandshakeError::Invalid);
    }
    both[..KEY_SIZE].copy_from_slice(kem);
    both[KEY_SIZE..].copy_from_slice(x25519);
    let info = [SESSION_DOMAIN, transcript.as_slice()].concat();
    let mut okm = Zeroizing::new([0u8; 2 * KEY_SIZE]);
    Hkdf::<Sha256>::new(Some(transcript), both.as_slice()).expand(&info, okm.as_mut()).expect("64 bytes is a valid HKDF length");
    Ok(okm)
}

/// A fresh X25519 secret, for one handshake. It never moves, so it is wiped where it lies.
struct Ephemeral(Locked<KEY_SIZE>);

impl Ephemeral {
    fn random() -> Ephemeral {
        Ephemeral(Locked::new(|secret| fill_random(secret))) // (clamped at each use)
    }

    fn public(&self) -> [u8; KEY_SIZE] {
        self.0.with(|secret| x25519(*secret, X25519_BASEPOINT_BYTES))
    }

    fn shared_with(&self, theirs: &[u8; KEY_SIZE]) -> Zeroizing<[u8; KEY_SIZE]> {
        self.0.with(|secret| Zeroizing::new(x25519(*secret, *theirs)))
    }
}

/// The initiator's fresh secrets: used once, then wiped.
struct Ephemerals {
    x25519: Ephemeral,
    /// AWS-LC wipes it as it frees it.
    kem: DecapsulationKey,
}

/// The initiator's side of the signed handshake.
///
/// Three messages: Init (the initiator's fresh X25519 and ML-KEM keys, signed),
/// Reply (the responder's fresh X25519 key and a secret encapsulated to the
/// ML-KEM key, signed together with the hash of the Init), Confirm (the
/// initiator signs the hashes of both). Each side installs the session only
/// once the peer has signed *its own* fresh key, so a replayed or delayed
/// message can never start a session: the replayer would have to sign the
/// fresh key with a helper key that the peer's identity key certified for this day.
/// Checking that against the *pinned* identity of the contact is what stops a man-in-the-middle.
/// Ephemeral keys give forward secrecy: once a session ends and its keys are
/// wiped, a later theft of the identity key does not reveal old messages.
/// Identity keys are Ed25519 only: a quantum computer could one day forge
/// signatures, and so pose as someone from then on, but not read what was recorded before.
pub struct Handshake {
    own: PublicIdentity,
    peer: PublicIdentity,
    context: Context,
    secrets: Option<Ephemerals>,
    offered: Offered,
}

impl Handshake {
    pub fn initiate(own: &Signer, peer: PublicIdentity, context: Context) -> Result<(Handshake, Init), HandshakeError> {
        traceless(|| Self::initiate_here(own, peer, context))
    }

    fn initiate_here(own: &Signer, peer: PublicIdentity, context: Context) -> Result<(Handshake, Init), HandshakeError> {
        if peer == own.public {
            return Err(HandshakeError::Invalid); // no session with yourself
        }
        let x25519 = Ephemeral::random();
        let (kem, kem_key) = new_kem_key().ok_or(HandshakeError::Invalid)?;
        let mut init = Init { ephemeral: x25519.public(), kem_key, proof: Proof::none() };
        init.proof = own.sign(|by| init.payload(&context, &own.public, &peer, by))?;
        let offered = Offered::from(&init);
        Ok((Handshake { own: own.public, peer, context, secrets: Some(Ephemerals { x25519, kem }), offered }, init))
    }

    /// Check the peer's reply; derive the session and the confirmation to send. Usable only once.
    pub fn complete(&mut self, own: &Signer, reply: &Reply) -> Result<(Session, Confirm), HandshakeError> {
        traceless(|| self.complete_here(own, reply))
    }

    fn complete_here(&mut self, own: &Signer, reply: &Reply) -> Result<(Session, Confirm), HandshakeError> {
        if self.secrets.is_none() {
            return Err(HandshakeError::Used);
        }
        if own.public != self.own {
            return Err(HandshakeError::Invalid);
        }
        let payload = |by: &Certificate| reply.payload(&self.context.reversed(), &self.peer, &self.own, by);
        let now = own.now();
        reply.proof.check(&self.peer, now, payload)?;
        if !constant_time_eq(&reply.answers, &self.offered.hash) {
            return Err(HandshakeError::Stale);
        }
        // Signed before the secrets are used up: without that, the reply would be of no use.
        let mut confirm = Confirm { init: self.offered.hash, answers: reply.hash(), proof: Proof::none() };
        confirm.proof = own.sign(|by| confirm.payload(&self.context, &self.own, &self.peer, by))?;
        let secrets = self.secrets.take().expect("checked"); // used once, then wiped
        let shared = secrets.x25519.shared_with(&reply.ephemeral);
        let kem = secrets.kem.decapsulate(Ciphertext::from(reply.kem_ciphertext.as_slice())).map_err(|_| HandshakeError::Invalid)?;
        let transcript =
            Transcript { context: self.context.clone(), initiator: self.own, responder: self.peer, init: &self.offered, reply };
        let mut session = transcript.session(kem.as_ref(), &shared, true)?;
        session.lasts = Some(Lasts::new(&confirm.proof, &reply.proof, now));
        Ok((session, confirm))
    }
}

/// A fresh ML-KEM key pair. None only if the system has no memory or randomness left.
fn new_kem_key() -> Option<(DecapsulationKey, Box<[u8; KEM_KEY_SIZE]>)> {
    let secret = DecapsulationKey::generate(&ML_KEM_768).ok()?;
    let public = secret.encapsulation_key().ok()?.key_bytes().ok()?.as_ref().to_vec();
    Some((secret, public.try_into().ok()?))
}

/// The responder's side: answers an [`Init`] at once, but hands out the
/// session only once the initiator confirms it.
pub struct Responder {
    own: PublicIdentity,
    peer: PublicIdentity,
    context: Context,
    /// The hashes of the Init and of our Reply, which the Confirm must name.
    init: [u8; 32],
    reply: [u8; 32],
    session: Option<Session>,
    /// How we signed the reply.
    proof: Proof,
    clock: Clock,
}

impl Responder {
    /// Check the peer's Init and answer it. The session is derived now and
    /// our ephemeral secrets wiped at once; nothing is usable before `confirm`.
    pub fn respond(own: &Signer, peer: PublicIdentity, context: Context, init: &Init) -> Result<(Responder, Reply), HandshakeError> {
        traceless(|| Self::respond_here(own, peer, context, init))
    }

    fn respond_here(own: &Signer, peer: PublicIdentity, context: Context, init: &Init) -> Result<(Responder, Reply), HandshakeError> {
        if peer == own.public {
            return Err(HandshakeError::Invalid);
        }
        let seen = context.reversed();
        init.proof.check(&peer, own.now(), |by| init.payload(&seen, &peer, &own.public, by))?;
        let offered = Offered::from(init);
        // A key that is not a proper one (FIPS 203, 7.2) is refused here.
        let kem_key = EncapsulationKey::new(&ML_KEM_768, init.kem_key.as_slice()).map_err(|_| HandshakeError::Invalid)?;
        let (sealed, kem) = kem_key.encapsulate().map_err(|_| HandshakeError::Invalid)?;
        let secret = Ephemeral::random();
        let mut reply = Reply {
            ephemeral: secret.public(),
            kem_ciphertext: sealed.as_ref().to_vec().try_into().map_err(|_| HandshakeError::Invalid)?,
            answers: offered.hash,
            proof: Proof::none(),
        };
        let shared = secret.shared_with(&init.ephemeral);
        let transcript = Transcript { context: seen, initiator: peer, responder: own.public, init: &offered, reply: &reply };
        let session = transcript.session(kem.as_ref(), &shared, false)?;
        reply.proof = own.sign(|by| reply.payload(&context, &own.public, &peer, by))?;
        let (hash, proof) = (reply.hash(), reply.proof);
        let responder =
            Responder { own: own.public, peer, context, init: offered.hash, reply: hash, session: Some(session), proof, clock: own.clock };
        Ok((responder, reply))
    }

    /// Check the initiator's confirmation and hand out the session. Usable only once.
    pub fn confirm(&mut self, confirm: &Confirm) -> Result<Session, HandshakeError> {
        if self.session.is_none() {
            return Err(HandshakeError::Used);
        }
        let payload = |by: &Certificate| confirm.payload(&self.context.reversed(), &self.peer, &self.own, by);
        let now = (self.clock)();
        confirm.proof.check(&self.peer, now, payload)?;
        if !constant_time_eq(&[confirm.init, confirm.answers].concat(), &[self.init, self.reply].concat()) {
            return Err(HandshakeError::Stale);
        }
        let mut session = self.session.take().expect("checked");
        session.lasts = Some(Lasts::new(&self.proof, &confirm.proof, now));
        Ok(session)
    }
}

// --- sessions -------------------------------------------------------------------------

/// An established, one-way-per-direction encrypted channel with a peer.
///
/// Every message uses a fresh key derived by a one-way hash ratchet, and the
/// previous chain key is wiped, so compromising the current state does not
/// expose earlier messages. Counters only move forward, so replays and stale
/// messages are rejected. The chain keys live in guarded memory (`locked`).
pub struct Session {
    send_chain: Locked<KEY_SIZE>,
    send_counter: u64,
    recv_chain: Locked<KEY_SIZE>,
    recv_counter: u64,
    /// Usually none: see [`Ahead`].
    ahead: Option<Ahead>,
    /// Of one that a handshake made.
    lasts: Option<Lasts>,
    ended: bool,
}

/// Every so many messages past the next expected one, a receiving chain key is kept.
const AHEAD_STEP: u64 = 8;
const AHEAD_KEYS: usize = (Session::MAX_SKIP / AHEAD_STEP) as usize;

/// Receiving chain keys derived past the next expected message, one in every
/// [`AHEAD_STEP`]. A message that skips ahead costs up to
/// [`Session::MAX_SKIP`] steps once; forged messages that claim far-ahead
/// counters again and again start from these instead of costing that much each.
///
/// They stay when the message turns out to be forged, so they are guarded like
/// the current chain key, from which each follows: all on one page. One is
/// wiped as soon as the session has moved up to it.
struct Ahead {
    /// The counter of the first key; the others follow [`AHEAD_STEP`] apart.
    first: u64,
    count: usize,
    keys: Locked<{ AHEAD_KEYS * KEY_SIZE }>,
}

impl Ahead {
    /// The counter of the key after the last.
    fn end(&self) -> u64 {
        self.first + self.count as u64 * AHEAD_STEP
    }

    /// Wipe the keys up to `counter`. False if none is left.
    fn forget_until(&mut self, counter: u64) -> bool {
        if counter < self.first {
            return true;
        }
        let gone = ((counter - self.first) / AHEAD_STEP + 1).min(self.count as u64) as usize;
        self.count -= gone;
        self.first += gone as u64 * AHEAD_STEP;
        let kept = self.count * KEY_SIZE;
        self.keys.update(|keys| {
            keys.copy_within(gone * KEY_SIZE..gone * KEY_SIZE + kept, 0);
            keys[kept..].zeroize();
        });
        self.count > 0
    }
}

const NONCE: [u8; 12] = [0; 12]; // safe: every message key is used exactly once

impl Session {
    pub const MAX_SKIP: u64 = 1000;

    pub fn new(send_chain: Zeroizing<[u8; KEY_SIZE]>, recv_chain: Zeroizing<[u8; KEY_SIZE]>) -> Self {
        Session {
            send_chain: Locked::from_bytes(&send_chain),
            send_counter: 0,
            recv_chain: Locked::from_bytes(&recv_chain),
            recv_counter: 0,
            ahead: None,
            lasts: None,
            ended: false,
        }
    }

    /// Until when it lasts. Whoever uses it has to look at that, and [`end`](Self::end) it.
    pub fn lasts(&self) -> Option<&Lasts> {
        self.lasts.as_ref()
    }

    /// Wipe its keys. Only its counters can still be read.
    pub fn end(&mut self) {
        self.ended = true;
        self.send_chain.update(|chain| chain.zeroize());
        self.recv_chain.update(|chain| chain.zeroize());
        self.ahead = None;
    }

    /// How many messages were sent in this session.
    pub fn next_send_counter(&self) -> u64 {
        self.send_counter
    }

    /// The counter the next message should carry; a larger one means a gap.
    pub fn next_receive_counter(&self) -> u64 {
        self.recv_counter
    }

    /// Return (message key, next chain key).
    fn step(chain: &[u8; KEY_SIZE]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        #[cfg(test)]
        tests::STEPS.with(|steps| steps.set(steps.get() + 1));
        let derive = |label: u8| {
            let mut mac = Hmac::<Sha256>::new_from_slice(chain).expect("HMAC takes any key size");
            mac.update(&[label]);
            // Written straight into memory that is wiped, not returned by value (a copy that is not).
            let mut key = Zeroizing::new([0u8; 32]);
            FixedOutput::finalize_into(mac, (&mut *key).into());
            key
        };
        (derive(1), derive(2))
    }

    fn ad(counter: u64, associated_data: &[u8]) -> Vec<u8> {
        [counter.to_be_bytes().as_slice(), associated_data].concat()
    }

    pub fn encrypt(&mut self, plaintext: &[u8], associated_data: &[u8]) -> Result<(u64, Vec<u8>), CryptoError> {
        if self.ended {
            return Err(CryptoError::new("this session has ended"));
        }
        if self.send_counter == u64::MAX {
            return Err(CryptoError::new("session exhausted; start a new one"));
        }
        let counter = self.send_counter;
        let (message_key, next) = self.send_chain.with(Self::step);
        self.send_chain.update(|chain| *chain = *next);
        self.send_counter += 1;
        let ct = ChaCha20Poly1305::new((&*message_key).into())
            .encrypt((&NONCE).into(), Payload { msg: plaintext, aad: &Self::ad(counter, associated_data) })
            .map_err(|_| CryptoError::new("encryption failed"))?;
        Ok((counter, ct))
    }

    pub fn decrypt(&mut self, counter: u64, ciphertext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.ended {
            return Err(CryptoError::new("this session has ended"));
        }
        if counter < self.recv_counter {
            return Err(CryptoError::new("replayed or out-of-date message"));
        }
        if counter - self.recv_counter > Self::MAX_SKIP {
            return Err(CryptoError::new("too many missing messages"));
        }
        // Look ahead without moving; only commit once the message is authentic,
        // so forged messages cannot desynchronise the session.
        let (message_key, next) = self.step_at(counter);
        let plaintext = ChaCha20Poly1305::new((&*message_key).into())
            .decrypt((&NONCE).into(), Payload { msg: ciphertext, aad: &Self::ad(counter, associated_data) })
            .map_err(|_| CryptoError::new("message failed authentication"))?;
        self.recv_chain.update(|chain| *chain = *next);
        self.recv_counter = counter + 1;
        if self.ahead.as_mut().is_some_and(|ahead| !ahead.forget_until(counter + 1)) {
            self.ahead = None;
        }
        Ok(plaintext)
    }

    /// `step` from the receiving chain key for `counter`, which is not behind the next expected one.
    fn step_at(&mut self, counter: u64) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        // From the last key known before it, or at it.
        let (mut at, (mut message_key, mut next)) = match &self.ahead {
            Some(ahead) if ahead.first <= counter => {
                let nearest = ((counter - ahead.first) / AHEAD_STEP).min(ahead.count as u64 - 1) as usize;
                let chain = |keys: &[u8; AHEAD_KEYS * KEY_SIZE]| Self::step(keys[nearest * KEY_SIZE..].first_chunk().expect("a whole key"));
                (ahead.first + nearest as u64 * AHEAD_STEP, ahead.keys.with(chain))
            }
            _ => (self.recv_counter, self.recv_chain.with(Self::step)),
        };
        let first = self.ahead.as_ref().map_or(self.recv_counter.saturating_add(AHEAD_STEP), Ahead::end);
        // All the room it can need: growing would leave copies behind.
        let mut found = Zeroizing::new(Vec::with_capacity(if counter < first { 0 } else { AHEAD_KEYS * KEY_SIZE }));
        while at < counter {
            at += 1;
            if at >= first && (at - first).is_multiple_of(AHEAD_STEP) {
                found.extend_from_slice(next.as_slice());
            }
            (message_key, next) = Self::step(&next);
        }
        if !found.is_empty() {
            let ahead = self.ahead.get_or_insert_with(|| Ahead { first, count: 0, keys: Locked::new(|keys| keys.fill(0)) });
            let start = ahead.count * KEY_SIZE;
            // It fits: the keys kept are all past `recv_counter`, and no more than MAX_SKIP past it.
            ahead.keys.update(|keys| keys[start..start + found.len()].copy_from_slice(&found));
            ahead.count += found.len() / KEY_SIZE;
        }
        (message_key, next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::{EphemeralSecret, PublicKey as XPublic};

    thread_local! {
        /// How many times [`Session::step`] ran.
        pub(super) static STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn bytes32(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    /// Known answers from RFC 8032 (7.1, test 1) and RFC 7748 (6.1), checked
    /// against a second implementation: keys and signatures made by earlier
    /// versions (and by Python) must keep verifying whatever the library version.
    #[test]
    fn standard_test_vectors() {
        let seed = bytes32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let identity = Identity::from_seed(&Zeroizing::new(seed)).unwrap();
        assert_eq!(identity.public().hex().replace(' ', ""), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let signature = identity.sign(b"");
        assert_eq!(
            hex::encode(signature),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(identity.public().verify(&signature, b"").is_ok());

        let (a, b) = (
            bytes32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
            bytes32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
        );
        let (a_public, b_public) =
            (x25519_dalek::x25519(a, x25519_dalek::X25519_BASEPOINT_BYTES), x25519_dalek::x25519(b, x25519_dalek::X25519_BASEPOINT_BYTES));
        assert_eq!(hex::encode(a_public), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(hex::encode(b_public), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        assert_eq!(hex::encode(x25519_dalek::x25519(a, b_public)), shared);
        assert_eq!(hex::encode(x25519_dalek::x25519(b, a_public)), shared);
    }

    /// The same for the other algorithms: whatever the library version, not one byte of what is
    /// written to files or sent may change. From RFC 6234 (8.5), RFC 4231 (4.3), RFC 5869 (A.1 and
    /// A.3), RFC 7914 (12), RFC 8439 (2.8.2) and draft-irtf-cfrg-xchacha-03 (A.1).
    #[test]
    fn hashes_derived_keys_and_ciphertexts_match_the_published_values() {
        let text = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(hex::encode(sha256(text)), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

        let mut mac = Hmac::<Sha256>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        let tag: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(hex::encode(tag), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

        let salt: Vec<u8> = (0..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        for (salt, info, expected) in [
            (Some(&salt[..]), &info[..], "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            (None, &[], "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
        ] {
            let mut okm = [0u8; 42];
            Hkdf::<Sha256>::new(salt, &[0x0b; 22]).expand(info, &mut okm).unwrap();
            assert_eq!(hex::encode(okm), expected);
        }

        // Chatty's own parameters; the RFC asks for 64 bytes, of which Chatty takes the first 32.
        let key = passphrase_key(b"pleaseletmein", b"SodiumChloride", 14).unwrap();
        assert_eq!(hex::encode(*key), "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2");

        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let nonce = [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let sealed = ChaCha20Poly1305::new((&key).into()).encrypt((&nonce).into(), Payload { msg, aad: &aad }).unwrap();
        assert_eq!(
            hex::encode(&sealed),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        );
        // store.json is sealed with the variant that has a longer nonce.
        let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
        let sealed = chacha20poly1305::XChaCha20Poly1305::new((&key).into()).encrypt((&nonce).into(), Payload { msg, aad: &aad }).unwrap();
        assert_eq!(
            hex::encode(&sealed),
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39\
             ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
        );
    }

    /// The libraries wipe their keys and states only with their "zeroize" feature: without it this
    /// does not compile. (All that HMAC and HKDF keep is states of SHA-256.)
    #[test]
    fn the_libraries_wipe_their_keys_and_states() {
        fn wiped<T: zeroize::ZeroizeOnDrop>() {}
        wiped::<ChaCha20Poly1305>();
        wiped::<chacha20poly1305::XChaCha20Poly1305>();
        wiped::<Sha256>();
        wiped::<SigningKey>();
        wiped::<EphemeralSecret>();
        wiped::<x25519_dalek::SharedSecret>();
    }

    const FAST: u8 = SCRYPT_LOG_N_MIN;

    fn pair() -> (Signer, Signer) {
        (Signer::generate(), Signer::generate())
    }

    fn context(own: &str, peer: &str) -> Context {
        Context { version: 5, relay: "relay.example.org".into(), own_name: own.into(), peer_name: peer.into() }
    }

    /// A whole handshake, a initiating: (a's session, b's session).
    fn sessions(a: &Signer, b: &Signer) -> (Session, Session) {
        let (mut ha, init) = Handshake::initiate(a, *b.public(), context("a", "b")).unwrap();
        let (mut hb, reply) = Responder::respond(b, *a.public(), context("b", "a"), &init).unwrap();
        let (sa, confirm) = ha.complete(a, &reply).unwrap();
        (sa, hb.confirm(&confirm).unwrap())
    }

    #[test]
    fn sign_and_verify() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let sig = a.sign(b"hello");
        a.public().verify(&sig, b"hello").unwrap();
        assert!(a.public().verify(&sig, b"hellO").is_err());
        assert!(b.public().verify(&sig, b"hello").is_err());
        assert!(a.public().verify(&sig[..63], b"hello").is_err());
    }

    #[test]
    fn public_identity_roundtrip_and_checks() {
        let a = Identity::generate();
        assert_eq!(PublicIdentity::from_hex(&a.public().hex()).unwrap(), *a.public());
        assert_eq!(PublicIdentity::from_raw(a.public().raw()).unwrap(), *a.public());
        assert!(PublicIdentity::from_raw(&[1; 31]).is_err());
        assert!(PublicIdentity::from_hex("zz").is_err());
        // The identity point (small order) is refused.
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        assert!(PublicIdentity::from_raw(&identity_point).is_err());
    }

    #[test]
    fn fingerprint_is_stable_readable_and_unique() {
        let (a, b) = pair();
        let fp = a.public().fingerprint();
        assert_eq!(fp, a.public().fingerprint());
        assert_eq!(fp.split(' ').count(), 8);
        assert!(fp.split(' ').all(|g| g.len() == 4));
        assert_ne!(fp, b.public().fingerprint());
    }

    #[test]
    fn encrypted_export_roundtrip_and_failures() {
        let a = Identity::generate();
        let blob = a.export_encrypted(b"correct horse", FAST).unwrap();
        let back = Identity::import_encrypted(&blob, b"correct horse").unwrap();
        assert_eq!(back.public(), a.public());
        assert!(Identity::import_encrypted(&blob, b"wrong").is_err());
        assert!(Identity::import_encrypted(b"garbage", b"x").is_err());
        assert!(a.export_encrypted(b"", FAST).is_err());
        assert!(!String::from_utf8_lossy(&blob).contains(&hex::encode(a.seed.with(|s| *s))));
    }

    #[test]
    fn export_uses_memory_hard_kdf_at_production_cost() {
        let a = Identity::generate();
        let blob = a.export_encrypted(b"pass phrase", PRODUCTION_SCRYPT_LOG_N).unwrap();
        let data = json::parse(&blob).unwrap();
        assert_eq!(data.get("kdf"), Some(&Value::str("scrypt")));
        assert_eq!(data.get("n"), Some(&Value::int(1u64 << 17)));
    }

    fn edit(blob: &[u8], key: &str, value: Value) -> Vec<u8> {
        let Value::Object(mut members) = json::parse(blob).unwrap() else { panic!() };
        for (k, v) in members.iter_mut() {
            if k == key {
                *v = value.clone();
            }
        }
        json::dumps(&Value::Object(members), false).unwrap().into_bytes()
    }

    #[test]
    fn import_rejects_unsafe_cost_tampering_and_unknown_formats() {
        let a = Identity::generate();
        let blob = a.export_encrypted(b"pw", FAST).unwrap();
        for bad in [Value::int(1 << 10), Value::int(1 << 20), Value::int((1 << 15) + 1), Value::Bool(true), Value::str("16384")] {
            assert!(Identity::import_encrypted(&edit(&blob, "n", bad), b"pw").is_err());
        }
        // A different (allowed) cost is authenticated: it cannot be swapped.
        assert!(Identity::import_encrypted(&edit(&blob, "n", Value::int(1 << 15)), b"pw").is_err());
        assert!(Identity::import_encrypted(&edit(&blob, "format", Value::str("other")), b"pw").is_err());
        assert!(Identity::import_encrypted(&edit(&blob, "kdf", Value::str("pbkdf2")), b"pw").is_err());
        let sealed = json::parse(&blob).unwrap().get("ciphertext").unwrap().as_str().unwrap().to_owned();
        let mut raw = B64.decode(sealed).unwrap();
        raw[0] ^= 1;
        assert!(Identity::import_encrypted(&edit(&blob, "ciphertext", Value::str(B64.encode(raw))), b"pw").is_err());
    }

    /// A key file sealed correctly, but with a salt of another size.
    fn keyfile_with_salt(identity: &Identity, salt: &[u8]) -> Vec<u8> {
        let n = 1u64 << FAST;
        let key = passphrase_key(b"pw", salt, FAST).unwrap();
        let nonce = [3u8; KEYFILE_NONCE];
        let seed = Zeroizing::new(identity.seed.with(|seed| *seed));
        let sealed = ChaCha20Poly1305::new((&*key).into())
            .encrypt((&nonce).into(), Payload { msg: seed.as_slice(), aad: format!("{KEYFILE_FORMAT}/scrypt/{n}").as_bytes() })
            .unwrap();
        let file = Value::object([
            ("format", Value::str(KEYFILE_FORMAT)),
            ("kdf", Value::str("scrypt")),
            ("n", Value::int(n)),
            ("salt", Value::str(B64.encode(salt))),
            ("nonce", Value::str(B64.encode(nonce))),
            ("ciphertext", Value::str(B64.encode(sealed))),
        ]);
        json::dumps_pretty(&file).unwrap().into_bytes()
    }

    #[test]
    fn import_refuses_a_salt_or_ciphertext_of_another_size() {
        let a = Identity::generate();
        assert_eq!(Identity::import_encrypted(&keyfile_with_salt(&a, &[1; KEYFILE_SALT]), b"pw").unwrap().public(), a.public());
        for size in [0, 1, 8, 15, 17, 32] {
            assert!(Identity::import_encrypted(&keyfile_with_salt(&a, &vec![1; size]), b"pw").is_err(), "salt of {size} bytes");
        }
        let blob = a.export_encrypted(b"pw", FAST).unwrap();
        let sealed = B64.decode(json::parse(&blob).unwrap().get("ciphertext").unwrap().as_str().unwrap()).unwrap();
        for bad in [&sealed[..KEYFILE_SEALED - 1], &[sealed.as_slice(), &[0]].concat()] {
            assert!(Identity::import_encrypted(&edit(&blob, "ciphertext", Value::str(B64.encode(bad))), b"pw").is_err());
        }
    }

    #[test]
    fn both_sides_can_talk_with_separate_directions() {
        let (a, b) = pair();
        let (mut sa, mut sb) = sessions(&a, &b);
        let (c, ct) = sa.encrypt(b"hi bob", b"ad").unwrap();
        assert_eq!(sb.decrypt(c, &ct, b"ad").unwrap(), b"hi bob");
        let (c2, ct2) = sb.encrypt(b"hi bob", b"ad").unwrap();
        assert_eq!(c2, 0);
        assert_ne!(ct, ct2); // each direction has its own key
        assert_eq!(sa.decrypt(c2, &ct2, b"ad").unwrap(), b"hi bob");
    }

    #[test]
    fn man_in_the_middle_and_misdirected_inits_are_rejected() {
        let (a, b) = pair();
        let mallory = Signer::generate();
        let (_, init) = Handshake::initiate(&mallory, *b.public(), context("a", "b")).unwrap();
        assert_eq!(Responder::respond(&b, *a.public(), context("b", "a"), &init).err(), Some(HandshakeError::Invalid));
        // An Init a made for someone else.
        let carol = Signer::generate();
        let (_, init) = Handshake::initiate(&a, *carol.public(), context("a", "b")).unwrap();
        assert!(Responder::respond(&b, *a.public(), context("b", "a"), &init).is_err());
    }

    /// Every part of the transcript is signed: change any one and the Init is refused.
    #[test]
    fn changing_any_transcript_field_breaks_verification() {
        let (a, b) = pair();
        let (_, init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        let carol = Signer::generate();
        let honest = context("b", "a");
        assert!(Responder::respond(&b, *a.public(), honest.clone(), &init).is_ok());
        let other_contexts = [
            Context { version: 4, ..honest.clone() }, // a downgrade
            Context { version: 6, ..honest.clone() },
            Context { relay: "other.example.org".into(), ..honest.clone() },
            Context { own_name: "c".into(), ..honest.clone() },
            Context { peer_name: "c".into(), ..honest.clone() },
            // Length prefixes: moving a character from one field to the next is another transcript.
            Context { relay: "relay.example.orgb".into(), own_name: "".into(), ..honest.clone() },
        ];
        for context in other_contexts {
            assert_eq!(Responder::respond(&b, *a.public(), context.clone(), &init).err(), Some(HandshakeError::Invalid), "{context:?}");
        }
        // Another recipient key, or another sender key.
        assert!(Responder::respond(&carol, *a.public(), honest.clone(), &init).is_err());
        assert!(Responder::respond(&b, *carol.public(), honest, &init).is_err());
        // The stage is signed: the same parts at another stage are other bytes.
        let signed = |stage| handshake_payload(stage, &context("a", "b"), a.public(), b.public(), &init.proof.certificate, &[&init.hash()]);
        assert_ne!(signed(Stage::Init), signed(Stage::Reply));
        assert_ne!(signed(Stage::Init), signed(Stage::Confirm));
    }

    /// Each field of each message, changed at its start, middle and end.
    #[test]
    fn tampering_with_any_field_of_any_message_is_refused() {
        let (a, b) = pair();
        let (mut ha, init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        let flips = |len: usize| [0, len / 2, len - 1];
        let refused = |bad: Init| {
            let result = Responder::respond(&b, *a.public(), context("b", "a"), &bad);
            assert_eq!(result.err(), Some(HandshakeError::Invalid));
        };
        flips(KEY_SIZE).iter().for_each(|&at| refused(edited(&init, |m| m.ephemeral[at] ^= 1)));
        flips(KEM_KEY_SIZE).iter().for_each(|&at| refused(edited(&init, |m| m.kem_key[at] ^= 1)));
        flips(SIGNATURE_SIZE).iter().for_each(|&at| refused(edited(&init, |m| m.proof.signature[at] ^= 1)));
        (0..CERTIFICATE_SIZE).for_each(|at| refused(edited(&init, |m| m.proof.certificate.0[at] ^= 1)));

        let (mut hb, reply) = Responder::respond(&b, *a.public(), context("b", "a"), &init).unwrap();
        let mut refused = |bad: Reply| assert_eq!(ha.complete(&a, &bad).err(), Some(HandshakeError::Invalid));
        flips(KEY_SIZE).iter().for_each(|&at| refused(edited(&reply, |m| m.ephemeral[at] ^= 1)));
        flips(KEM_CIPHERTEXT_SIZE).iter().for_each(|&at| refused(edited(&reply, |m| m.kem_ciphertext[at] ^= 1)));
        flips(32).iter().for_each(|&at| refused(edited(&reply, |m| m.answers[at] ^= 1)));
        flips(SIGNATURE_SIZE).iter().for_each(|&at| refused(edited(&reply, |m| m.proof.signature[at] ^= 1)));
        (0..CERTIFICATE_SIZE).for_each(|at| refused(edited(&reply, |m| m.proof.certificate.0[at] ^= 1)));

        // None of that used the handshake up.
        let (mut sa, confirm) = ha.complete(&a, &reply).unwrap();
        assert_eq!(ha.complete(&a, &reply).err(), Some(HandshakeError::Used));
        let mut refused = |bad: Confirm| assert_eq!(hb.confirm(&bad).err(), Some(HandshakeError::Invalid));
        flips(32).iter().for_each(|&at| refused(edited(&confirm, |m| m.init[at] ^= 1)));
        flips(32).iter().for_each(|&at| refused(edited(&confirm, |m| m.answers[at] ^= 1)));
        flips(SIGNATURE_SIZE).iter().for_each(|&at| refused(edited(&confirm, |m| m.proof.signature[at] ^= 1)));
        (0..CERTIFICATE_SIZE).for_each(|at| refused(edited(&confirm, |m| m.proof.certificate.0[at] ^= 1)));
        let mut sb = hb.confirm(&confirm).unwrap();
        assert_eq!(hb.confirm(&confirm).err(), Some(HandshakeError::Used));
        let (counter, ct) = sa.encrypt(b"hi", b"").unwrap();
        assert_eq!(sb.decrypt(counter, &ct, b"").unwrap(), b"hi");
    }

    fn edited<T: Clone>(message: &T, edit: impl FnOnce(&mut T)) -> T {
        let mut message = message.clone();
        edit(&mut message);
        message
    }

    /// Someone who learns one of the two shared secrets, by breaking X25519 or
    /// ML-KEM, still lacks the keys: both matter, and so does the transcript.
    #[test]
    fn session_keys_need_both_shared_secrets() {
        let keys = |transcript: u8, kem: u8, x25519: u8| *session_keys(&[transcript; 32], &[kem; 32], &[x25519; 32]).unwrap();
        let real = keys(1, 2, 3);
        assert_eq!(real, keys(1, 2, 3));
        assert_ne!(real[..KEY_SIZE], real[KEY_SIZE..], "each direction has its own");
        for other in [keys(9, 2, 3), keys(1, 9, 3), keys(1, 2, 9), keys(1, 3, 2)] {
            assert_ne!(real[..KEY_SIZE], other[..KEY_SIZE]);
            assert_ne!(real[KEY_SIZE..], other[KEY_SIZE..]);
        }
        assert!(session_keys(&[1; 32], &[], &[3; 32]).is_err(), "never without one of them");
    }

    /// The same in a whole handshake: a responder who signs everything properly, but
    /// encapsulated to another key, or sent another X25519 key than it used, gets no common session.
    #[test]
    fn a_session_needs_both_key_exchanges_to_agree() {
        let (a, b) = pair();
        for wrong_kem in [false, true] {
            let (mut ha, init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
            let (hb, honest) = Responder::respond(&b, *a.public(), context("b", "a"), &init).unwrap();
            let mut reply = honest.clone();
            if wrong_kem {
                let (_, other_key) = new_kem_key().unwrap();
                let (sealed, _) = EncapsulationKey::new(&ML_KEM_768, other_key.as_slice()).unwrap().encapsulate().unwrap();
                reply.kem_ciphertext = sealed.as_ref().to_vec().try_into().unwrap();
            } else {
                reply.ephemeral = XPublic::from(&EphemeralSecret::random()).to_bytes();
            }
            reply.proof = b.sign(|by| reply.payload(&context("b", "a"), b.public(), a.public(), by)).unwrap();
            let (mut sa, _) = ha.complete(&a, &reply).unwrap();
            let mut sb = hb.session.unwrap();
            let (counter, ct) = sa.encrypt(b"hi", b"").unwrap();
            assert!(sb.decrypt(counter, &ct, b"").is_err(), "wrong KEM: {wrong_kem}");
        }
    }

    #[test]
    fn an_improper_kem_key_is_refused_even_when_signed() {
        let (a, b) = pair();
        let (_, mut init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        init.kem_key[..1152].fill(0xff); // coefficients of 4095, above the modulus
        init.proof = a.sign(|by| init.payload(&context("a", "b"), a.public(), b.public(), by)).unwrap();
        assert_eq!(Responder::respond(&b, *a.public(), context("b", "a"), &init).err(), Some(HandshakeError::Invalid));
    }

    /// A relay replays an old Init whose ephemeral secret leaked: it can
    /// compute the candidate session's keys, but without the initiator's
    /// identity key it cannot confirm them, so the responder never uses them.
    #[test]
    fn a_confirm_needs_the_initiators_identity_key() {
        let (a, b) = pair();
        let (_, init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        let (mut hb, reply) = Responder::respond(&b, *a.public(), context("b", "a"), &init).unwrap();
        let mallory = Signer::generate();
        let mut forged = Confirm { init: init.hash(), answers: reply.hash(), proof: Proof::none() };
        forged.proof = mallory.sign(|by| forged.payload(&context("a", "b"), a.public(), b.public(), by)).unwrap();
        assert_eq!(hb.confirm(&forged).err(), Some(HandshakeError::Invalid));
        // Nor does the Init's own signature, or the Reply's, pass for a confirmation.
        let reused = Confirm { proof: init.proof, ..forged.clone() };
        assert_eq!(hb.confirm(&reused).err(), Some(HandshakeError::Invalid));
        let reflected = Confirm { proof: reply.proof, ..forged };
        assert_eq!(hb.confirm(&reflected).err(), Some(HandshakeError::Invalid));
    }

    #[test]
    fn a_genuine_reply_to_an_older_init_is_stale_not_invalid() {
        let (a, b) = pair();
        let (_, old) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        let (_, late) = Responder::respond(&b, *a.public(), context("b", "a"), &old).unwrap();
        let (mut newer, init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        assert_eq!(newer.complete(&a, &late).err(), Some(HandshakeError::Stale));
        // The handshake still works with the real answer.
        let (mut hb, reply) = Responder::respond(&b, *a.public(), context("b", "a"), &init).unwrap();
        let (_, confirm) = newer.complete(&a, &reply).unwrap();
        // A responder that answered again holds a newer candidate: the earlier confirmation is stale for it.
        let (mut again, _) = Responder::respond(&b, *a.public(), context("b", "a"), &init).unwrap();
        assert_eq!(again.confirm(&confirm).err(), Some(HandshakeError::Stale));
        hb.confirm(&confirm).unwrap();
    }

    #[test]
    fn cannot_handshake_with_self_and_low_order_points_fail() {
        let a = Signer::generate();
        assert!(Handshake::initiate(&a, *a.public(), context("a", "a")).is_err());
        let b = Signer::generate();
        // b signs a low-order ephemeral key: the exchange must still refuse it.
        let (_, mut init) = Handshake::initiate(&b, *a.public(), context("b", "a")).unwrap();
        init.ephemeral = [0; 32];
        init.proof = b.sign(|by| init.payload(&context("b", "a"), b.public(), a.public(), by)).unwrap();
        assert_eq!(Responder::respond(&a, *b.public(), context("a", "b"), &init).err(), Some(HandshakeError::Invalid));
        let (mut ha, init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        let (_, mut reply) = Responder::respond(&b, *a.public(), context("b", "a"), &init).unwrap();
        reply.ephemeral = [0; 32];
        reply.proof = b.sign(|by| reply.payload(&context("b", "a"), b.public(), a.public(), by)).unwrap();
        assert_eq!(ha.complete(&a, &reply).err(), Some(HandshakeError::Invalid));
    }

    /// Where the first such byte is. (The C library's own search: there are gigabytes to look at, and a debug build of
    /// ours takes minutes for that.)
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn first_of(byte: u8, within: &[u8]) -> Option<usize> {
        // SAFETY: reads the bytes of `within` only. What comes out is null or points to one of them.
        let there = unsafe { libc::memchr(within.as_ptr().cast(), byte.into(), within.len()) };
        (!there.is_null()).then(|| there.addr() - within.as_ptr().addr())
    }

    /// Where these secrets are in this process's memory. They are given with every bit flipped, or this would find itself.
    #[cfg(target_os = "linux")]
    fn found(flipped: &[(&'static str, Vec<u8>)]) -> std::collections::BTreeMap<&'static str, usize> {
        use std::os::unix::fs::FileExt;
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let mut piece = vec![0; 1 << 20];
        let mut counts = std::collections::BTreeMap::new();
        for line in maps.lines().filter(|line| line.split(' ').nth(1).is_some_and(|may| may.ends_with('p')) && !line.ends_with("[vvar]")) {
            let (start, end) = line.split(' ').next().unwrap().split_once('-').unwrap();
            let (mut at, end) = (u64::from_str_radix(start, 16).unwrap(), u64::from_str_radix(end, 16).unwrap());
            while at < end {
                let length = piece.len().min((end - at) as usize);
                let Ok(got @ 1..) = memory.read_at(&mut piece[..length], at) else { break };
                for (what, flipped) in flipped {
                    // (not by a zero: nearly all of the memory is that, and each one would be looked at)
                    let by = flipped.iter().position(|byte| *byte != !0).unwrap_or(0);
                    let mut from = by;
                    while let Some(next) = piece.get(from..got).and_then(|rest| first_of(!flipped[by], rest)) {
                        from += next + 1;
                        let here = piece[from - 1 - by..got].get(..flipped.len());
                        *counts.entry(*what).or_default() +=
                            usize::from(here.is_some_and(|here| here.iter().zip(flipped).all(|(a, b)| *a == !*b)));
                    }
                }
                piece.fill(0);
                if at + got as u64 == end || got <= 64 {
                    break; // (the rest of it may be gone by now)
                }
                at += got as u64 - 64; // a secret can lie across two pieces
            }
        }
        counts
    }

    /// Do `work` on a thread that then stands still until `end` is dropped, with its stack as `work` left it.
    #[cfg(target_os = "linux")]
    fn standing<'s, R: Send + 's>(
        scope: &'s std::thread::Scope<'s, '_>,
        end: &std::sync::Arc<std::sync::RwLock<()>>,
        work: impl FnOnce() -> R + Send + 's,
    ) -> R {
        let (done, result) = std::sync::mpsc::channel();
        let end = end.clone();
        scope.spawn(move || {
            done.send(Box::new(work())).unwrap();
            drop(end.read());
        });
        *result.recv().unwrap()
    }

    /// Runs in the release build too, whose compiler puts other copies aside (`cargo test --release --lib traces`).
    /// That this passes doesn't show that `traceless` could do without `scrub_stack`: what a compiler leaves on the stack
    /// differs from build to build, and this looks at one moment. In dumps of a running chat without that wipe, the helper
    /// key's scalar was in 1 of 12.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_handshake_leaves_no_traces_of_its_secrets() {
        // In a process of its own: while other tests run, memory comes and goes between the list of it and the look at it, and
        // a look that finds a hole misses what comes after it.
        if std::env::var_os("CHATTY_TRACES_CHILD").is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child.args(["--exact", "crypto::tests::a_handshake_leaves_no_traces_of_its_secrets", "--nocapture"]);
            let out = child.env("CHATTY_TRACES_CHILD", "1").output().unwrap();
            let said = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success() && said.contains("1 passed"), "{said}");
            return;
        }
        fn flip(secret: &[u8]) -> Vec<u8> {
            secret.iter().map(|byte| !byte).collect()
        }
        // (what the test itself learns is wiped here, not by what it tests)
        #[inline(never)]
        fn learn(work: &mut dyn FnMut()) {
            work();
            crate::hardening::scrub_stack();
        }
        let (a, b) = pair();
        let (a, b) = (&a, &b);
        let still = std::sync::Arc::new(std::sync::RwLock::new(()));
        std::thread::scope(|scope| {
            let until = still.write().unwrap();
            let mut secrets = Vec::new();
            learn(&mut || a.at(SystemTime::now()).seed.with(|seed| secrets.push(("helper key", flip(seed)))));
            // What is locked away can't even be read this way, where the system has secret memory: then no copy may be found.
            let kept = found(&secrets)["helper key"];
            assert!(kept <= 1, "nowhere but where it is kept: {kept}");
            let (mut ha, init) = standing(scope, &still, move || Handshake::initiate(a, *b.public(), context("a", "b")).unwrap());
            learn(&mut || {
                let kept = ha.secrets.as_ref().unwrap();
                kept.x25519.0.with(|secret| secrets.push(("X25519 key", flip(secret))));
                let kem = kept.kem.key_bytes().unwrap();
                secrets.push(("ML-KEM key", flip(&kem.as_ref()[100..164])));
            });
            let before = found(&secrets);
            assert!(before["X25519 key"] <= kept && before["helper key"] <= kept, "nowhere but where it is kept: {before:?}");
            assert_eq!(before["ML-KEM key"], 1, "the test sees what it looks for, and only where it is kept");
            let (mut hb, reply) = standing(scope, &still, move || Responder::respond(b, *a.public(), context("b", "a"), &init).unwrap());
            learn(&mut || {
                let kept = ha.secrets.as_ref().unwrap();
                secrets.push(("X25519 secret", flip(kept.x25519.shared_with(&reply.ephemeral).as_slice())));
                let kem = kept.kem.decapsulate(Ciphertext::from(reply.kem_ciphertext.as_slice())).unwrap();
                secrets.push(("ML-KEM secret", flip(kem.as_ref())));
            });
            let (sa, confirm) = standing(scope, &still, move || ha.complete(a, &reply).unwrap());
            let sb = standing(scope, &still, move || hb.confirm(&confirm).unwrap());
            learn(&mut || sa.send_chain.with(|key| secrets.push(("session key", flip(key)))));
            // (nothing comes after a login's signature that would overwrite what it left)
            standing(scope, &still, move || a.sign(|_| b"a login".to_vec()).unwrap());
            let after = found(&secrets);
            for (what, times) in &after {
                let may = match *what {
                    "session key" => 2 * kept, // each side has one
                    "helper key" => kept,
                    _ => 0,
                };
                assert!(*times <= may, "{what}: {after:?}");
            }
            drop((sa, sb));
            let gone = found(&secrets);
            assert!(gone.iter().all(|(what, times)| *times == if *what == "helper key" { kept } else { 0 }), "{gone:?}");
            drop(until);
        });
    }

    fn at(hours: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000 / HOUR * HOUR + hours * HOUR)
    }

    const MINUTES: Duration = Duration::from_secs(60);

    /// One bit of the key is another while it signs, as if it had flipped in a register: the page itself is in order.
    #[test]
    fn a_signature_made_with_a_flipped_bit_never_leaves() {
        let flipped = |seed: &Locked<32>| Locked::new(|slot| seed.with(|seed| (*slot = *seed, slot[7] ^= 1).1));
        if let Ok(who) = std::env::var("CHATTY_FLIPPED_CHILD") {
            let mut me = Identity::generate();
            let mut helper = Helper::new(&me, at(0));
            assert!(helper.sign_at(at(0), |_| b"right".to_vec()).is_ok() && me.sign(b"right") == me.sign(b"right"));
            if who == "identity" {
                me.seed = flipped(&me.seed);
                me.sign(b"a login"); // must not return
            } else {
                helper.seed = flipped(&helper.seed);
                let _ = helper.sign_at(at(0), |_| b"a login".to_vec()); // nor this
            }
            std::process::exit(0);
        }
        for who in ["identity", "helper"] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child.args(["--exact", "crypto::tests::a_signature_made_with_a_flipped_bit_never_leaves", "--nocapture"]);
            let status = child.env("CHATTY_FLIPPED_CHILD", who).status().unwrap();
            assert_eq!(status.code(), Some(crate::integrity::TAMPER_EXIT), "{who}: {status:?}");
        }
    }

    #[test]
    fn what_a_helper_key_opened_lasts_no_longer_than_it() {
        let made = |hours| {
            let signer = Signer::with_clock(Helper::new(&Identity::generate(), at(hours)), SystemTime::now);
            signer.at(at(hours)).sign_at(at(hours), |_| vec![]).unwrap()
        };
        let (early, late) = (made(0), made(9)); // they end at 25 and 34
        for (ours, theirs) in [(&early, &late), (&late, &early)] {
            let lasts = Lasts::new(ours, theirs, at(9));
            assert!(!lasts.is_over(at(25) + 9 * MINUTES) && lasts.is_over(at(25) + LEFT_OPEN), "the earlier of the two counts");
        }
        // Only a newer key of ours renews our side, and in the last hour only.
        let mut lasts = Lasts::new(&early, &late, at(9));
        assert!(lasts.is_due(late.expires(), at(24)) && !lasts.is_due(late.expires(), at(23)) && !lasts.is_due(early.expires(), at(24)));
        lasts.renew_ours(&made(24), at(24));
        assert!(!lasts.is_due(at(49), at(24)) && !lasts.is_over(at(34)) && lasts.is_over(at(35)), "then theirs is the earlier");
        lasts.renew_theirs(&early, at(24));
        assert!(!lasts.is_over(at(34)), "an older one changes nothing");
        lasts.renew_theirs(&made(30), at(30));
        assert!(!lasts.is_over(at(49)) && lasts.is_over(at(50)));
        // A clock that is set back doesn't keep it open: the other one goes on.
        let lasts = Lasts::new(&early, &late, at(9));
        let after = |time: Duration| Instant::now() + time;
        assert!(!lasts.is_over_by(at(9), after(960 * MINUTES)) && lasts.is_over_by(at(9), after(960 * MINUTES + LEFT_OPEN)));
    }

    #[test]
    fn an_ended_session_has_no_keys_left() {
        let (a, b) = pair();
        let (mut ha, init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        let (mut hb, reply) = Responder::respond(&b, *a.public(), context("b", "a"), &init).unwrap();
        let (mut sa, confirm) = ha.complete(&a, &reply).unwrap();
        let mut sb = hb.confirm(&confirm).unwrap();
        assert!(sa.lasts().is_some() && sb.lasts().is_some());
        let (counter, sealed) = sa.encrypt(b"hello", b"").unwrap();
        let (skipped, later) = sa.encrypt(b"more", b"").unwrap();
        assert_eq!(sb.decrypt(counter, &sealed, b"").unwrap(), b"hello");
        sb.end();
        sb.send_chain.with(|key| assert_eq!(key, &[0; 32]));
        sb.recv_chain.with(|key| assert_eq!(key, &[0; 32]));
        assert!(sb.decrypt(skipped, &later, b"").is_err() && sb.encrypt(b"no", b"").is_err());
    }

    /// What a helper key signs counts for a day, and only as whose it is.
    #[test]
    fn a_helper_key_counts_for_a_day_and_for_its_owner() {
        let (me, other) = (Identity::generate(), Identity::generate());
        let made = at(0) + 59 * MINUTES;
        let helper = Helper::new(&me, made);
        assert_eq!(helper.expires(), at(25), "a day, from a time that says only the hour");
        let payload = |by: &Certificate| [b"a login".as_slice(), by.as_bytes()].concat();
        let proof = helper.sign_at(made, payload).unwrap();
        let check = |now| proof.check(me.public(), now, payload);
        for good in [made, at(0) - 10 * MINUTES, at(24) + 59 * MINUTES] {
            assert_eq!(check(good), Ok(()));
        }
        // No leave at the end: that would be time for whoever stole it.
        for bad in [at(0) - 11 * MINUTES, at(25), at(1000), UNIX_EPOCH] {
            assert_eq!(check(bad), Err(ProofError::Clock));
        }
        assert_eq!(proof.check(other.public(), made, payload), Err(ProofError::Invalid));
        assert_eq!(proof.check(me.public(), made, |_| b"another".to_vec()), Err(ProofError::Invalid));
        // The certificate of one key does not serve another, though both are hers.
        let second = Helper::new(&me, made).sign_at(made, payload).unwrap();
        let mixed = Proof { certificate: second.certificate, ..proof };
        assert_eq!(mixed.check(me.public(), made, payload), Err(ProofError::Invalid));
        // The identity key itself signs no login and no handshake.
        let direct = Proof { signature: me.sign(&payload(&proof.certificate)), ..proof };
        assert_eq!(direct.check(me.public(), made, payload), Err(ProofError::Invalid));
    }

    /// Whoever has the identity key for a moment gets no more than a day out of it either: what
    /// is valid for longer, or says a time that Chatty never says, is refused, though signed by it.
    #[test]
    fn certificates_that_chatty_would_not_make_are_refused() {
        let me = Identity::generate();
        let key = SigningKey::from_bytes(&[7; 32]);
        let start = seconds(at(0));
        let check = |certificate: Certificate| {
            let payload = |by: &Certificate| by.as_bytes().to_vec();
            let signature = key.sign(&payload(&certificate)).to_bytes();
            Proof { certificate, signature }.check(me.public(), at(0) + MINUTES, payload)
        };
        let public = key.verifying_key().to_bytes();
        assert_eq!(check(Certificate::new(&me, &public, start, start + LONGEST)), Ok(()));
        for (from, until) in [
            (start, start + LONGEST + HOUR),
            (start, u64::MAX / HOUR * HOUR),
            (0, start + HOUR),
            (start - 60, start + LONGEST - 60),
            (start, start + LONGEST - 1),
            (start, start),
            (start + HOUR, start),
        ] {
            assert_eq!(check(Certificate::new(&me, &public, from, until)), Err(ProofError::Invalid), "{from} to {until}");
        }
        // Another version, properly signed.
        let mut other = Certificate::new(&me, &public, start, start + LONGEST);
        other.0[0] = 2;
        let (said, signature) = other.0.split_at_mut(CERTIFICATE_SIZE - SIGNATURE_SIZE);
        signature.copy_from_slice(&me.sign(&Certificate::payload(me.public(), said)));
        assert_eq!(check(other), Err(ProofError::Invalid));
    }

    #[test]
    fn nothing_is_signed_with_a_helper_key_that_has_run_out() {
        let me = Identity::generate();
        let signs = |helper: &Helper, now| helper.sign_at(now, |_| panic!("signed")).unwrap_err();
        let helper = Helper::new(&me, at(0));
        for now in [at(0), at(0) - 10 * MINUTES, at(25) - MINUTES] {
            assert!(helper.counts(now), "also as the clock was just set back a little");
        }
        for now in [at(25), at(30), at(0) - 11 * MINUTES] {
            assert!(!helper.counts(now));
            assert_eq!(signs(&helper, now), Expired);
        }
        let (old, b) = (Signer::new(Helper::new(&me, SystemTime::now() - 26 * 60 * MINUTES)), Signer::generate());
        assert!(!old.counts(SystemTime::now()));
        assert_eq!(Handshake::initiate(&old, *b.public(), context("a", "b")).err(), Some(HandshakeError::Expired));
        let (mut hb, init) = Handshake::initiate(&b, *old.public(), context("b", "a")).unwrap();
        assert_eq!(Responder::respond(&old, *b.public(), context("a", "b"), &init).err(), Some(HandshakeError::Expired));
        // A handshake that it ran out under goes on after the next unlock.
        old.renew(Helper::new(&me, SystemTime::now())).unwrap();
        let (mut answers, reply) = Responder::respond(&old, *b.public(), context("a", "b"), &init).unwrap();
        b.renew(Helper::new(&Identity::generate(), SystemTime::now())).unwrap_err();
        let (mut sb, confirm) = hb.complete(&b, &reply).unwrap();
        let mut sa = answers.confirm(&confirm).unwrap();
        let (counter, sealed) = sb.encrypt(b"hi", b"").unwrap();
        assert_eq!(sa.decrypt(counter, &sealed, b"").unwrap(), b"hi");
    }

    /// Friends see the certificate of whatever signs, so a new helper key takes over at the full hour, and not as you unlock.
    #[test]
    fn friends_do_not_see_when_you_unlock() {
        let me = Identity::generate();
        let signer = Signer::new(Helper::new(&me, at(0) + 5 * MINUTES));
        let shows = |now| signer.at(now).certificate;
        let first = shows(at(3));
        let second = Helper::new(&me, at(3) + 20 * MINUTES);
        let third = Helper::new(&me, at(3) + 40 * MINUTES);
        let (never, last) = (second.certificate, third.certificate);
        // (what `renew` does, at a time of the test's own)
        signer.keys().next = Some(Arc::new(second));
        assert_eq!(shows(at(3) + 21 * MINUTES), first);
        signer.keys().next = Some(Arc::new(third));
        assert_eq!(signer.expires(), at(28), "you are asked a day after the last unlock");
        let before = Arc::downgrade(&signer.at(at(3) + 41 * MINUTES));
        for now in [at(3) + 41 * MINUTES, at(4) - Duration::from_secs(1), at(3) - 5 * MINUTES] {
            assert_eq!(shows(now), first);
        }
        assert!(before.upgrade().is_some());
        assert!(signer.counts(at(4)));
        assert!(before.upgrade().is_none(), "the one before is wiped, though nothing was signed");
        assert_eq!(shows(at(4)), last);
        assert_ne!(last, never);
        assert!(signer.counts(at(28) - MINUTES) && !signer.counts(at(28)));
        // One that ran out makes way at once. So does one of a clock that was wrong.
        for (unlocked, now) in [(at(40) + 7 * MINUTES, at(40) + 8 * MINUTES), (at(2) + 7 * MINUTES, at(2) + 8 * MINUTES)] {
            let next = Helper::new(&me, unlocked);
            let certificate = next.certificate;
            signer.keys().next = Some(Arc::new(next));
            assert_eq!(shows(now), certificate);
        }
        // And in a running chat.
        let running = Signer::new(Helper::new(&me, SystemTime::now()));
        let seen = |signer: &Signer| signer.sign(|_| vec![]).unwrap().certificate;
        let old = seen(&running);
        running.renew(Helper::new(&me, SystemTime::now() + 60 * MINUTES)).unwrap();
        assert_eq!(seen(&running), old);
    }

    /// Unlocking makes a new helper key: neither a handshake under way nor a session notices.
    #[test]
    fn a_renewal_breaks_nothing_under_way() {
        let me = Identity::generate();
        let (a, b) = (Signer::new(Helper::new(&me, SystemTime::now())), Signer::generate());
        let change = || a.keys().now = Arc::new(Helper::new(&me, SystemTime::now()));
        let (mut ha, init) = Handshake::initiate(&a, *b.public(), context("a", "b")).unwrap();
        change();
        let (mut hb, reply) = Responder::respond(&b, *a.public(), context("b", "a"), &init).unwrap();
        let (mut sa, confirm) = ha.complete(&a, &reply).unwrap();
        assert_ne!(confirm.proof.certificate, init.proof.certificate);
        change();
        let mut sb = hb.confirm(&confirm).unwrap();
        let (counter, sealed) = sa.encrypt(b"hi", b"").unwrap();
        assert_eq!(sb.decrypt(counter, &sealed, b"").unwrap(), b"hi");
    }

    /// An old message of theirs is told from a forged one: it warns of a clock, not of an impostor.
    #[test]
    fn a_handshake_of_another_day_is_about_the_clock() {
        let (me, b) = (Identity::generate(), Signer::generate());
        let made = SystemTime::now() - 48 * 60 * MINUTES;
        let helper = Helper::new(&me, made);
        let (_, mut init) = Handshake::initiate(&Signer::new(Helper::new(&me, SystemTime::now())), *b.public(), context("a", "b")).unwrap();
        init.proof = helper.sign_at(made, |by| init.payload(&context("a", "b"), me.public(), b.public(), by)).unwrap();
        assert_eq!(Responder::respond(&b, *me.public(), context("b", "a"), &init).err(), Some(HandshakeError::Clock));
    }

    #[test]
    fn fresh_sessions_have_fresh_keys() {
        let (a, b) = pair();
        let (mut s1, _) = sessions(&a, &b);
        let (mut s2, _) = sessions(&a, &b);
        assert_ne!(s1.encrypt(b"x", b"").unwrap().1, s2.encrypt(b"x", b"").unwrap().1);
    }

    #[test]
    fn ratchet_rejects_tampering_replays_and_big_gaps() {
        let (a, b) = pair();
        let (mut sa, mut sb) = sessions(&a, &b);
        let msgs: Vec<_> = (0..5).map(|i| sa.encrypt(format!("m{i}").as_bytes(), b"ad").unwrap()).collect();
        assert_ne!(msgs[0].1, sa.encrypt(b"m0", b"ad").unwrap().1);
        let mut bad = msgs[0].1.clone();
        bad[0] ^= 1;
        assert!(sb.decrypt(0, &bad, b"ad").is_err());
        assert!(sb.decrypt(0, &msgs[0].1, b"other").is_err());
        assert!(sb.decrypt(1, &msgs[0].1, b"ad").is_err());
        // A failed decrypt does not break the session.
        assert_eq!(sb.decrypt(0, &msgs[0].1, b"ad").unwrap(), b"m0");
        assert!(sb.decrypt(0, &msgs[0].1, b"ad").is_err()); // replay
                                                            // Lost messages are tolerated, and the counter reveals the gap.
        assert_eq!(sb.next_receive_counter(), 1);
        assert_eq!(sb.decrypt(3, &msgs[3].1, b"ad").unwrap(), b"m3");
        assert_eq!(sb.next_receive_counter(), 4);
        assert!(sb.decrypt(2, &msgs[2].1, b"ad").is_err()); // older after newer
        assert!(sb.decrypt(4 + Session::MAX_SKIP + 1, &msgs[4].1, b"ad").is_err());
    }

    /// The chain key for each counter from 0 on, computed the plain way.
    fn chain_keys(session: &Session, count: usize) -> Vec<[u8; 32]> {
        let mut keys = vec![session.recv_chain.with(|chain| *chain)];
        while keys.len() < count {
            keys.push(*Session::step(&keys[keys.len() - 1]).1);
        }
        keys
    }

    /// The keys kept ahead are the right ones, and none is behind: that would undo forward secrecy.
    fn check_ahead(session: &Session, chain: &[[u8; 32]]) {
        assert_eq!(session.recv_chain.with(|key| *key), chain[session.recv_counter as usize]);
        let Some(ahead) = &session.ahead else { return };
        assert!(ahead.count > 0 && ahead.first > session.recv_counter);
        ahead.keys.with(|keys| {
            let (kept, rest) = keys.split_at(ahead.count * KEY_SIZE);
            for (i, key) in kept.chunks(KEY_SIZE).enumerate() {
                assert_eq!(key, chain[ahead.first as usize + i * AHEAD_STEP as usize]);
            }
            assert!(rest.iter().all(|byte| *byte == 0), "what is behind is wiped");
        });
    }

    #[test]
    fn far_ahead_forgeries_cost_their_steps_once() {
        let (a, b) = pair();
        let (mut sa, mut sb) = sessions(&a, &b);
        let chain = chain_keys(&sb, 3000);
        let msgs: Vec<_> = (0..1200).map(|i| sa.encrypt(format!("m{i}").as_bytes(), b"").unwrap()).collect();
        for _ in 0..3 {
            assert!(sb.decrypt(Session::MAX_SKIP, &[0; 40], b"").is_err());
            assert_eq!(sb.ahead.as_ref().unwrap().count, AHEAD_KEYS); // derived once, kept
            check_ahead(&sb, &chain);
        }
        // Genuine messages still decrypt, skipping ahead or not, and forgeries in between change nothing.
        for i in [2, 3, 5, 6, 7, 8, 9, 16, 23, 24, 100, 1099, 1100, 1108, 1199] {
            assert_eq!(sb.decrypt(i, &msgs[i as usize].1, b"").unwrap(), format!("m{i}").as_bytes());
            check_ahead(&sb, &chain);
            for skip in [Session::MAX_SKIP, i % 9, i % 1000, 999, Session::MAX_SKIP] {
                assert!(sb.decrypt(i + 1 + skip, &[0; 40], b"").is_err());
                check_ahead(&sb, &chain);
            }
            // All are known by now: what is forged from here on costs a few steps, wherever it claims to be.
            for skip in 0..=Session::MAX_SKIP {
                STEPS.set(0);
                assert!(sb.decrypt(i + 1 + skip, &[0; 40], b"").is_err());
                assert!(STEPS.get() <= AHEAD_STEP as usize, "{} steps to skip {skip}", STEPS.get());
            }
        }
    }

    #[test]
    fn no_key_is_kept_ahead_in_an_ordinary_session() {
        let (a, b) = pair();
        let (mut sa, mut sb) = sessions(&a, &b);
        for i in 0..50 {
            let (counter, ct) = sa.encrypt(b"x", b"").unwrap();
            if i % 20 != 0 {
                sb.decrypt(counter, &ct, b"").unwrap();
                assert!(sb.ahead.is_none());
            }
        }
        // Nor after a real gap.
        for _ in 0..500 {
            sa.encrypt(b"lost", b"").unwrap();
        }
        let (counter, ct) = sa.encrypt(b"x", b"").unwrap();
        sb.decrypt(counter, &ct, b"").unwrap();
        assert!(sb.ahead.is_none());
    }

    /// Made by Chatty 0.5.0, for the passphrase "made by 0.5.0".
    const FROM_0_5_0: &str = r#"{
  "format": "chatty-identity-v1",
  "kdf": "scrypt",
  "n": 131072,
  "salt": "yGKGpTj2KUdssH7/3buGpw==",
  "nonce": "BnIMKL2Olvg9keM5",
  "ciphertext": "G95RWcAK7ubJ39ZaQfNt3e4EB8TYcDsrcLVZkFkqi5Ctsl8LHqx0wNEsIuz5yx4f"
}"#;
    const KEY_FROM_0_5_0: &str = "85ab8acb04a05839163e84a20f30ce88557d69538a028a3f3816091579832b92";

    #[test]
    fn a_key_file_from_0_5_0_opens() {
        let file = KeyFile::parse(FROM_0_5_0.as_bytes()).unwrap();
        assert!(file.tie().is_none());
        assert_eq!(file.open(b"made by 0.5.0", None).unwrap().public().hex(), KEY_FROM_0_5_0);
    }

    fn tied() -> (Identity, RecoveryCode, DeviceKey, Vec<u8>) {
        let (identity, code) = (Identity::generate(), RecoveryCode::generate());
        let device = DeviceKey::generate(&code).unwrap();
        let blob = identity.export(b"pw", Some(&device), FAST).unwrap();
        (identity, code, device, blob)
    }

    #[test]
    fn a_tied_key_file_needs_both_the_passphrase_and_the_secret() {
        let (identity, _, device, blob) = tied();
        let file = KeyFile::parse(&blob).unwrap();
        assert_eq!(file.tie().unwrap().name(), device.name());
        assert_eq!(file.open(b"pw", Some(device.secret())).unwrap().public(), identity.public());
        assert!(file.open(b"wrong", Some(device.secret())).is_err());
        assert!(file.open(b"pw", None).is_err());
        assert!(Identity::import_encrypted(&blob, b"pw").is_err());
        let another = DeviceKey::generate(&RecoveryCode::generate()).unwrap();
        assert!(file.open(b"pw", Some(another.secret())).is_err());
        let untied = KeyFile::parse(&identity.export_encrypted(b"pw", FAST).unwrap()).unwrap();
        assert!(untied.open(b"pw", Some(device.secret())).is_err(), "a secret that the file does not ask for");
        let text = String::from_utf8(blob).unwrap();
        assert!(!text.contains(&B64.encode(device.secret().as_slice())) && !text.contains(&hex::encode(device.secret().as_slice())));
    }

    #[test]
    fn the_recovery_code_brings_the_secret_back_but_opens_nothing_alone() {
        let (identity, code, device, blob) = tied();
        let file = KeyFile::parse(&blob).unwrap();
        let back = DeviceKey::recover(file.tie().unwrap(), &RecoveryCode::parse(&code.text()).unwrap()).unwrap();
        assert_eq!(back.secret(), device.secret());
        assert_eq!(file.open(b"pw", Some(back.secret())).unwrap().public(), identity.public());
        assert!(file.open(b"", Some(back.secret())).is_err());
        assert!(DeviceKey::recover(file.tie().unwrap(), &RecoveryCode::generate()).is_err());
        // Another passphrase: the same code still brings the secret back.
        let again = KeyFile::parse(&back_with(&identity, &back)).unwrap();
        assert!(DeviceKey::recover(again.tie().unwrap(), &code).is_ok());
    }

    fn back_with(identity: &Identity, device: &DeviceKey) -> Vec<u8> {
        identity.export(b"another", Some(device), FAST).unwrap()
    }

    #[test]
    fn nothing_in_a_tied_key_file_can_be_changed_unnoticed() {
        let (_, _, device, blob) = tied();
        let opens = |blob: &[u8]| KeyFile::parse(blob).and_then(|file| file.open(b"pw", Some(device.secret()))).is_ok();
        assert!(opens(&blob));
        let data = json::parse(&blob).unwrap();
        for field in ["salt", "nonce", "ciphertext", "device", "recovery"] {
            let raw = B64.decode(data.get(field).unwrap().as_str().unwrap()).unwrap();
            let mut flipped = raw.clone();
            flipped[0] ^= 1;
            for bad in [flipped.as_slice(), &raw[1..], &[raw.as_slice(), &[0]].concat()] {
                assert!(!opens(&edit(&blob, field, Value::str(B64.encode(bad)))), "{field}");
            }
        }
        assert!(!opens(&edit(&blob, "n", Value::int(1 << 15))));
        assert!(!opens(&edit(&blob, "format", Value::str(KEYFILE_FORMAT))), "nor be passed off as an untied one");
    }
}
