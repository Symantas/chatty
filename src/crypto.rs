//! Cryptographic core of Chatty.
//!
//! Everything here is built from well-reviewed primitives (the dalek and
//! RustCrypto crates); no cryptographic algorithm is implemented by hand.
//!
//! * Identity keys:   Ed25519 (long-term, used only for signing).
//! * Key agreement:   X25519 with fresh *ephemeral* keys per session, signed by the
//!   identity key so a man-in-the-middle cannot substitute his own.
//! * Key derivation:  HKDF-SHA256 for session keys, HMAC-SHA256 for the ratchet,
//!   scrypt (memory-hard) for the passphrase-protected key file.
//! * Encryption:      ChaCha20-Poly1305 (authenticated: tampering is detected).
//!
//! Every secret (private keys, chain keys, message keys, derived passphrase
//! keys) is wiped from memory when it is dropped (`zeroize`), something the
//! Python version of Chatty could not do.

use std::fmt;
use std::hash::{Hash, Hasher};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPublic, ReusableSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::json::{self, Value};
use crate::locked::Locked;

pub const KEY_SIZE: usize = 32;
/// The ChaCha20-Poly1305 authentication tag on every ciphertext.
pub const TAG_SIZE: usize = 16;
pub const SIGNATURE_SIZE: usize = 64;
const FINGERPRINT_DOMAIN: &[u8] = b"chatty/fingerprint/v1";
const HANDSHAKE_DOMAIN: &[u8] = b"chatty/handshake/v2";
const SESSION_DOMAIN: &[u8] = b"chatty/session/v1";

/// scrypt cost for the identity file, as log2(N): N = 2^17 costs ~128 MiB of memory per guess.
pub const PRODUCTION_SCRYPT_LOG_N: u8 = 17;
pub const SCRYPT_LOG_N_MIN: u8 = 14;
pub const SCRYPT_LOG_N_MAX: u8 = 18;
const KEYFILE_FORMAT: &str = "chatty-identity-v1";
const KEYFILE_FIELDS: [&str; 6] = ["format", "kdf", "n", "salt", "nonce", "ciphertext"];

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
    OsRng.fill_bytes(&mut out);
    out
}

/// Fill `out` with random bytes from the OS, in place.
pub fn fill_random(out: &mut [u8]) {
    OsRng.fill_bytes(out);
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Equality that takes the same time wherever the inputs differ.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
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
    fn from_signing_key(key: SigningKey) -> Result<Self, CryptoError> {
        let public = PublicIdentity::from_raw(key.verifying_key().as_bytes())?;
        let seed = Locked::new(|slot| slot.copy_from_slice(key.as_bytes()));
        Ok(Identity { seed, public })
    }

    pub fn generate() -> Self {
        loop {
            // A weak public key from a random seed is astronomically unlikely; never accept one.
            // A random 32-byte seed, exactly as ed25519's own key generation makes one.
            let seed = Zeroizing::new(random_bytes::<32>());
            if let Ok(identity) = Self::from_signing_key(SigningKey::from_bytes(&seed)) {
                return identity;
            }
        }
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    pub fn sign(&self, data: &[u8]) -> [u8; SIGNATURE_SIZE] {
        self.seed.with(|seed| SigningKey::from_bytes(seed).sign(data).to_bytes())
    }

    /// Seal the private key under a passphrase.
    ///
    /// scrypt is *memory-hard*: every guess costs an attacker ~128 MiB of RAM
    /// and a noticeable fraction of a second, which makes brute-forcing a
    /// stolen key file far more expensive than with plain PBKDF2.
    pub fn export_encrypted(&self, passphrase: &[u8], log_n: u8) -> Result<Vec<u8>, CryptoError> {
        if passphrase.is_empty() {
            return Err(CryptoError::new("a passphrase is required"));
        }
        if !(SCRYPT_LOG_N_MIN..=SCRYPT_LOG_N_MAX).contains(&log_n) {
            return Err(CryptoError::new("unsafe scrypt cost"));
        }
        let salt: [u8; 16] = random_bytes();
        let nonce: [u8; 12] = random_bytes();
        let n: u64 = 1 << log_n;
        let key = passphrase_key(passphrase, &salt, log_n)?;
        let seed = Zeroizing::new(self.seed.with(|seed| *seed));
        let header = keyfile_header(n);
        let sealed = ChaCha20Poly1305::new(key.as_ref().into())
            .encrypt((&nonce).into(), Payload { msg: seed.as_ref(), aad: &header })
            .map_err(|_| CryptoError::new("cannot seal the key"))?;
        let file = Value::object([
            ("format", Value::str(KEYFILE_FORMAT)),
            ("kdf", Value::str("scrypt")),
            ("n", Value::int(n)),
            ("salt", Value::str(B64.encode(salt))),
            ("nonce", Value::str(B64.encode(nonce))),
            ("ciphertext", Value::str(B64.encode(sealed))),
        ]);
        Ok(json::dumps_pretty(&file).map_err(|e| CryptoError(e.0))?.into_bytes())
    }

    pub fn import_encrypted(blob: &[u8], passphrase: &[u8]) -> Result<Self, CryptoError> {
        Self::try_import(blob, passphrase).map_err(|_| CryptoError::new("wrong passphrase or corrupted key file"))
    }

    fn try_import(blob: &[u8], passphrase: &[u8]) -> Result<Self, ()> {
        let data = json::parse(blob).map_err(|_| ())?;
        let members = data.as_object().ok_or(())?;
        if members.len() != KEYFILE_FIELDS.len() || !members.iter().all(|(k, _)| KEYFILE_FIELDS.contains(&k.as_str())) {
            return Err(());
        }
        if data.get("format").and_then(Value::as_str) != Some(KEYFILE_FORMAT) || data.get("kdf").and_then(Value::as_str) != Some("scrypt") {
            return Err(());
        }
        // Bounded, so a crafted file can neither weaken nor exhaust memory.
        let n = match data.get("n") {
            Some(Value::Int(n)) => *n,
            _ => return Err(()),
        };
        let log_n = (SCRYPT_LOG_N_MIN..=SCRYPT_LOG_N_MAX).find(|&l| 1i128 << l == n).ok_or(())?;
        let field = |name: &str| -> Result<Vec<u8>, ()> { B64.decode(data.get(name).and_then(Value::as_str).ok_or(())?).map_err(|_| ()) };
        let (salt, nonce, sealed) = (field("salt")?, field("nonce")?, field("ciphertext")?);
        let nonce: [u8; 12] = nonce.as_slice().try_into().map_err(|_| ())?;
        let key = passphrase_key(passphrase, &salt, log_n).map_err(|_| ())?;
        let header = keyfile_header(1 << log_n);
        let seed = Zeroizing::new(
            ChaCha20Poly1305::new(key.as_ref().into()).decrypt((&nonce).into(), Payload { msg: &sealed, aad: &header }).map_err(|_| ())?,
        );
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(seed.as_slice().try_into().map_err(|_| ())?);
        Self::from_signing_key(SigningKey::from_bytes(&seed)).map_err(|_| ())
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
    let params = scrypt::Params::new(log_n, 8, 1, KEY_SIZE).map_err(|_| CryptoError::new("unsafe scrypt cost"))?;
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    scrypt::scrypt(passphrase, salt, &params, key.as_mut()).map_err(|_| CryptoError::new("key derivation failed"))?;
    Ok(key)
}

/// Authenticated along with the key, so the parameters cannot be swapped.
fn keyfile_header(n: u64) -> Vec<u8> {
    format!("{KEYFILE_FORMAT}/scrypt/{n}").into_bytes()
}

// --- the handshake ------------------------------------------------------------------

/// What one side sends to the other to start a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeOffer {
    pub ephemeral: [u8; KEY_SIZE],
    pub signature: [u8; SIGNATURE_SIZE],
    /// True when answering the peer's offer; covered by the signature.
    pub reply: bool,
}

/// One side of a signed ephemeral X25519 key exchange.
///
/// Each side signs `(its ephemeral key, its identity, the peer's identity,
/// whether it is a reply)`, and a reply also the ephemeral key of the offer
/// it answers: a late or replayed reply can never complete a newer offer.
/// Verifying the peer's signature against the *pinned* public identity of the
/// contact is what stops a man-in-the-middle: he cannot sign as your friend.
/// Ephemeral keys give forward secrecy: once a session ends and its keys are
/// dropped (and wiped), a later theft of the identity key does not reveal old messages.
pub struct Handshake {
    own: PublicIdentity,
    peer: PublicIdentity,
    reply: bool,
    ephemeral: Option<ReusableSecret>,
    ephemeral_public: [u8; KEY_SIZE],
    peer_ephemeral: Option<[u8; KEY_SIZE]>,
}

impl Handshake {
    pub fn new(own: &Identity, peer: PublicIdentity, reply: bool) -> Result<Self, CryptoError> {
        if peer == own.public {
            return Err(CryptoError::new("cannot open a session with yourself"));
        }
        let secret = ReusableSecret::random(); // from the operating system's generator
        let ephemeral_public = XPublic::from(&secret).to_bytes();
        Ok(Handshake { own: own.public, peer, reply, ephemeral: Some(secret), ephemeral_public, peer_ephemeral: None })
    }

    /// `answered`: for a reply, the ephemeral key of the offer it answers.
    pub fn signed_payload(ephemeral: &[u8], sender: &PublicIdentity, recipient: &PublicIdentity, reply: bool, answered: &[u8]) -> Vec<u8> {
        let mut out = HANDSHAKE_DOMAIN.to_vec();
        out.push(if reply { b'R' } else { b'I' });
        out.extend_from_slice(ephemeral);
        out.extend_from_slice(answered);
        out.extend_from_slice(sender.raw());
        out.extend_from_slice(recipient.raw());
        out
    }

    /// Our offer. A reply is made only after `complete`, to name what it answers.
    pub fn offer(&self, own: &Identity) -> Result<HandshakeOffer, CryptoError> {
        if own.public != self.own {
            return Err(CryptoError::new("not this handshake's identity"));
        }
        let answered: &[u8] = if self.reply {
            self.peer_ephemeral.as_ref().ok_or_else(|| CryptoError::new("complete the offer before replying to it"))?
        } else {
            &[]
        };
        let payload = Self::signed_payload(&self.ephemeral_public, &self.own, &self.peer, self.reply, answered);
        Ok(HandshakeOffer { ephemeral: self.ephemeral_public, signature: own.sign(&payload), reply: self.reply })
    }

    /// Verify the peer's offer and derive the session. Usable only once.
    pub fn complete(&mut self, peer_offer: &HandshakeOffer) -> Result<Session, CryptoError> {
        let Some(secret) = self.ephemeral.as_ref() else {
            return Err(CryptoError::new("handshake already completed"));
        };
        let answered: &[u8] = if peer_offer.reply { &self.ephemeral_public } else { &[] };
        let payload = Self::signed_payload(&peer_offer.ephemeral, &self.peer, &self.own, peer_offer.reply, answered);
        self.peer.verify(&peer_offer.signature, &payload)?;
        let shared = secret.diffie_hellman(&XPublic::from(peer_offer.ephemeral));
        if !shared.was_contributory() {
            return Err(CryptoError::new("invalid ephemeral key")); // a low-order point
        }
        let shared = Zeroizing::new(shared.to_bytes());
        self.ephemeral = None; // forget (and wipe) the private ephemeral key
        self.peer_ephemeral = Some(peer_offer.ephemeral);
        Ok(self.derive_session(&shared, &peer_offer.ephemeral))
    }

    fn derive_session(&self, shared: &[u8; 32], peer_ephemeral: &[u8; KEY_SIZE]) -> Session {
        // Both sides must derive identical keys, so order the transcript canonically.
        // The side that sorts "low" sends on the first key and receives on the second.
        let me = [self.own.raw().as_slice(), &self.ephemeral_public].concat();
        let them = [self.peer.raw().as_slice(), peer_ephemeral].concat();
        let (low, high) = if me <= them { (&me, &them) } else { (&them, &me) };
        let info = [SESSION_DOMAIN, low, high].concat();
        let mut okm = Zeroizing::new([0u8; 2 * KEY_SIZE]);
        Hkdf::<Sha256>::new(None, shared).expand(&info, okm.as_mut()).expect("64 bytes is a valid HKDF length");
        let mut first = [0u8; KEY_SIZE];
        let mut second = [0u8; KEY_SIZE];
        first.copy_from_slice(&okm[..KEY_SIZE]);
        second.copy_from_slice(&okm[KEY_SIZE..]);
        let session = if me == *low { Session::new(first, second) } else { Session::new(second, first) };
        first.zeroize();
        second.zeroize();
        session
    }
}

// --- sessions -------------------------------------------------------------------------

/// An established, one-way-per-direction encrypted channel with a peer.
///
/// Every message uses a fresh key derived by a one-way hash ratchet, and the
/// previous chain key is wiped, so compromising the current state does not
/// expose earlier messages. Counters only move forward, so replays and stale
/// messages are rejected.
pub struct Session {
    send_chain: Zeroizing<[u8; KEY_SIZE]>,
    send_counter: u64,
    recv_chain: Zeroizing<[u8; KEY_SIZE]>,
    recv_counter: u64,
}

const NONCE: [u8; 12] = [0; 12]; // safe: every message key is used exactly once

impl Session {
    pub const MAX_SKIP: u64 = 1000;

    pub fn new(send_chain: [u8; KEY_SIZE], recv_chain: [u8; KEY_SIZE]) -> Self {
        Session { send_chain: Zeroizing::new(send_chain), send_counter: 0, recv_chain: Zeroizing::new(recv_chain), recv_counter: 0 }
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
        let derive = |label: u8| {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(chain).expect("HMAC takes any key size");
            mac.update(&[label]);
            Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()))
        };
        (derive(1), derive(2))
    }

    fn ad(counter: u64, associated_data: &[u8]) -> Vec<u8> {
        [counter.to_be_bytes().as_slice(), associated_data].concat()
    }

    pub fn encrypt(&mut self, plaintext: &[u8], associated_data: &[u8]) -> Result<(u64, Vec<u8>), CryptoError> {
        if self.send_counter == u64::MAX {
            return Err(CryptoError::new("session exhausted; start a new one"));
        }
        let counter = self.send_counter;
        let (message_key, next) = Self::step(&self.send_chain);
        self.send_chain = next;
        self.send_counter += 1;
        let ct = ChaCha20Poly1305::new(message_key.as_ref().into())
            .encrypt((&NONCE).into(), Payload { msg: plaintext, aad: &Self::ad(counter, associated_data) })
            .map_err(|_| CryptoError::new("encryption failed"))?;
        Ok((counter, ct))
    }

    pub fn decrypt(&mut self, counter: u64, ciphertext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if counter < self.recv_counter {
            return Err(CryptoError::new("replayed or out-of-date message"));
        }
        if counter - self.recv_counter > Self::MAX_SKIP {
            return Err(CryptoError::new("too many missing messages"));
        }
        // Advance a *copy* of the chain; only commit once the message is authentic,
        // so forged messages cannot desynchronise the session.
        let mut chain = self.recv_chain.clone();
        for _ in 0..counter - self.recv_counter {
            chain = Self::step(&chain).1;
        }
        let (message_key, next) = Self::step(&chain);
        let plaintext = ChaCha20Poly1305::new(message_key.as_ref().into())
            .decrypt((&NONCE).into(), Payload { msg: ciphertext, aad: &Self::ad(counter, associated_data) })
            .map_err(|_| CryptoError::new("message failed authentication"))?;
        self.recv_chain = next;
        self.recv_counter = counter + 1;
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes32(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    /// Known answers from RFC 8032 (7.1, test 1) and RFC 7748 (6.1), checked
    /// against a second implementation: keys and signatures made by earlier
    /// versions (and by Python) must keep verifying whatever the library version.
    #[test]
    fn standard_test_vectors() {
        let seed = bytes32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let identity = Identity::from_signing_key(SigningKey::from_bytes(&seed)).unwrap();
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

    const FAST: u8 = SCRYPT_LOG_N_MIN;

    fn pair() -> (Identity, Identity) {
        (Identity::generate(), Identity::generate())
    }

    fn sessions(a: &Identity, b: &Identity) -> (Session, Session) {
        let mut ha = Handshake::new(a, *b.public(), false).unwrap();
        let offer = ha.offer(a).unwrap();
        let mut hb = Handshake::new(b, *a.public(), true).unwrap();
        let sb = hb.complete(&offer).unwrap();
        let reply = hb.offer(b).unwrap();
        (ha.complete(&reply).unwrap(), sb)
    }

    #[test]
    fn sign_and_verify() {
        let (a, b) = pair();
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
    fn man_in_the_middle_and_misdirected_offers_are_rejected() {
        let (a, b) = pair();
        let mallory = Identity::generate();
        let offer = Handshake::new(&mallory, *b.public(), false).unwrap().offer(&mallory).unwrap();
        let mut hb = Handshake::new(&b, *a.public(), true).unwrap();
        assert!(hb.complete(&offer).is_err());
        // An offer a made for someone else.
        let carol = Identity::generate();
        let offer = Handshake::new(&a, *carol.public(), false).unwrap().offer(&a).unwrap();
        assert!(Handshake::new(&b, *a.public(), true).unwrap().complete(&offer).is_err());
        // A tampered ephemeral key or flipped reply flag.
        let good = Handshake::new(&a, *b.public(), false).unwrap().offer(&a).unwrap();
        let mut tampered = good;
        tampered.ephemeral[0] ^= 1;
        assert!(Handshake::new(&b, *a.public(), true).unwrap().complete(&tampered).is_err());
        let mut flipped = good;
        flipped.reply = true;
        assert!(Handshake::new(&b, *a.public(), true).unwrap().complete(&flipped).is_err());
    }

    #[test]
    fn handshake_is_single_use_and_replies_bind_the_offer() {
        let (a, b) = pair();
        let mut ha = Handshake::new(&a, *b.public(), false).unwrap();
        let offer = ha.offer(&a).unwrap();
        let mut hb = Handshake::new(&b, *a.public(), true).unwrap();
        assert!(hb.offer(&b).is_err()); // a reply only after completing
        hb.complete(&offer).unwrap();
        assert!(hb.complete(&offer).is_err());
        let reply = hb.offer(&b).unwrap();
        // The reply answers ha's offer; a newer offer by a cannot be completed with it.
        let mut newer = Handshake::new(&a, *b.public(), false).unwrap();
        assert!(newer.complete(&reply).is_err());
        ha.complete(&reply).unwrap();
    }

    #[test]
    fn cannot_handshake_with_self_and_low_order_points_fail() {
        let a = Identity::generate();
        assert!(Handshake::new(&a, *a.public(), false).is_err());
        let b = Identity::generate();
        // b signs a low-order ephemeral key: the exchange must still refuse it.
        let zero = [0u8; 32];
        let payload = Handshake::signed_payload(&zero, b.public(), a.public(), false, b"");
        let offer = HandshakeOffer { ephemeral: zero, signature: b.sign(&payload), reply: false };
        let mut h = Handshake::new(&a, *b.public(), true).unwrap();
        assert!(h.complete(&offer).is_err());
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
}
