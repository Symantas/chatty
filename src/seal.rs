// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What a chat's window holds, encrypted in memory: only what is being drawn is ever in the clear.
//!
//! While Chatty is open, lines, drafts and what you type are encrypted under a random key, the
//! open key, which lives in a guarded page (see `locked`). Locking wipes that key, and with it all
//! of them at once: there is nothing else to find and wipe, and nobody to wait for.
//!
//! The key is there a second time, encrypted under a key that only a signature of your identity
//! gives, so your passphrase brings it back. What comes while Chatty is locked is encrypted to a
//! public key, whose private half is kept the same way: Chatty can add to it, and not read it.
//! Each unlock makes a new open key and encrypts everything again under it: a key that leaked once
//! opens nothing that is kept later.
//!
//! ```text
//! wrap key   = HKDF-SHA256(salt: random, new each time, signature of WRAP_MESSAGE, WRAP_DOMAIN)
//! wrapped    = ChaCha20-Poly1305(wrap key, open key ‖ private half)
//! while open = ChaCha20-Poly1305(open key, a new nonce each time, text)
//! locked     = HPKE (RFC 9180), base mode: X25519, HKDF-SHA256, ChaCha20-Poly1305; a new one for each text
//! ```
//!
//! Every text is bound to where it belongs, and what comes while Chatty is locked is numbered too.
//! None of this is ever written to disk.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::{fill_random, random_bytes, Identity};
use crate::hardening::scrub_stack;
use crate::locked::Locked;

const KEY: usize = 32;
const NONCE: usize = 12;
const WRAP_DOMAIN: &[u8] = b"chatty/window-wrap/v1";
/// Never signed for anything else: whoever has the signature can open a locked window.
const WRAP_MESSAGE: &[u8] = b"chatty/window-wrap/v1: derive the key that opens a locked window";
const LOCKED_DOMAIN: &[u8] = b"chatty/window-locked/v1";

/// Why what is locked stays locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    Changed,
    /// Chatty locked once more, while your passphrase was being checked.
    LockedAgain,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealError::Changed => {
                "What this chat keeps in memory does not open with your keys: it was changed. Close Chatty, and open it again."
            }
            SealError::LockedAgain => "Chatty locked again. Type your passphrase once more.",
        })
    }
}

impl std::error::Error for SealError {}

/// A text, encrypted.
#[derive(Clone)]
pub struct Sealed(Kind);

#[derive(Clone)]
enum Kind {
    /// Under the open key, with this nonce.
    Open(u64, Vec<u8>),
    /// To the public key, while Chatty was locked: its number, and the one-time public key.
    Locked(u64, [u8; KEY], Vec<u8>),
}

impl Sealed {
    /// Its number, if it came while Chatty was locked: they are counted from 0 at each lock.
    pub fn number(&self) -> Option<u64> {
        match &self.0 {
            Kind::Open(..) => None,
            Kind::Locked(number, ..) => Some(*number),
        }
    }
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sealed(..)")
    }
}

/// The open key and the private half, as only your identity opens them.
struct Wrapped {
    salt: [u8; KEY],
    sealed: Vec<u8>,
}

/// The keys of a window.
pub struct Seal {
    /// None while locked.
    open: Option<Locked<KEY>>,
    /// The open key from before the last lock, until all is encrypted [again](Reader::again) under the new one.
    old: Option<Locked<KEY>>,
    /// The private half for what came while it was locked, until that is [settled](Seal::settle).
    came: Option<Locked<KEY>>,
    /// None until an identity was there: then it can't be locked.
    wrapped: Option<Wrapped>,
    public: PublicKey,
    nonces: AtomicU64,
    /// The first nonce of the open key: those before it are the old one's.
    since: u64,
    /// How many texts were encrypted since it was locked.
    numbers: AtomicU64,
}

impl Default for Seal {
    fn default() -> Seal {
        Seal::new()
    }
}

impl Seal {
    /// With an open key of its own. It can be locked once it was [opened](Seal::open) with your identity.
    pub fn new() -> Seal {
        Seal {
            open: Some(Locked::new(|key| fill_random(key))),
            old: None,
            came: None,
            wrapped: None,
            public: PublicKey::from([0; KEY]), // replaced before anything can lock
            nonces: AtomicU64::new(0),
            since: 0,
            numbers: AtomicU64::new(0),
        }
    }

    pub fn is_locked(&self) -> bool {
        self.open.is_none()
    }

    /// At the start of a chat, and at each unlock. Everything can be read again then, also what came
    /// while it was locked, until [`settle`](Seal::settle). After a lock there is a new open key, so that whoever saw the one
    /// before can read nothing of what you keep from now on; the next lock has a new key pair.
    pub fn open(&mut self, identity: &Identity) -> Result<(), SealError> {
        let opened = self.open_and_wrap(identity);
        scrub_stack();
        opened
    }

    #[inline(never)]
    fn open_and_wrap(&mut self, identity: &Identity) -> Result<(), SealError> {
        let secret = Zeroizing::new(identity.sign(WRAP_MESSAGE));
        let cipher = |salt: &[u8; KEY]| {
            let mut key = Zeroizing::new([0u8; KEY]);
            Hkdf::<Sha256>::new(Some(salt), secret.as_ref()).expand(WRAP_DOMAIN, key.as_mut()).expect("32 bytes is a valid HKDF length");
            ChaCha20Poly1305::new((&*key).into())
        };
        let mut before = None;
        if self.open.is_none() {
            let wrapped = self.wrapped.as_ref().ok_or(SealError::Changed)?;
            let sealed = Payload { msg: &wrapped.sealed, aad: self.public.as_bytes() };
            let both = Zeroizing::new(cipher(&wrapped.salt).decrypt((&[0; NONCE]).into(), sealed).map_err(|_| SealError::Changed)?);
            let (open, private) = both.split_at_checked(KEY).ok_or(SealError::Changed)?;
            let (open, private) = (open.try_into().map_err(|_| SealError::Changed)?, private.try_into().map_err(|_| SealError::Changed)?);
            before = Some((Locked::from_bytes(open), Locked::from_bytes(private), Locked::new(|key| fill_random(key))));
        }
        let new = before.as_ref().map(|(_, _, new)| new);
        let Some(open) = new.or(self.open.as_ref()) else { return Err(SealError::Changed) };
        let private = StaticSecret::random();
        let public = PublicKey::from(&private);
        let mut both = Zeroizing::new([0u8; 2 * KEY]);
        open.with(|key| both[..KEY].copy_from_slice(key));
        both[KEY..].copy_from_slice(private.as_bytes());
        // (one key for one text: the salt is new each time)
        let salt = random_bytes();
        let sealed = Payload { msg: both.as_slice(), aad: public.as_bytes() };
        let sealed = cipher(&salt).encrypt((&[0; NONCE]).into(), sealed).map_err(|_| SealError::Changed)?;
        (self.wrapped, self.public) = (Some(Wrapped { salt, sealed }), public);
        if let Some((old, came, new)) = before {
            (self.old, self.came, self.open) = (Some(old), Some(came), Some(new));
            self.since = *self.nonces.get_mut();
        }
        Ok(())
    }

    /// Wipe the keys that open anything. False if no identity could ever bring them back: then it stays open.
    pub fn lock(&mut self) -> bool {
        if self.wrapped.is_none() {
            return false;
        }
        if self.open.is_some() {
            (self.open, self.old, self.came) = (None, None, None);
            self.numbers = AtomicU64::new(0);
        }
        true
    }

    /// Wipe the keys for good: Chatty is about to end, and nothing is to open any more, not even with your passphrase.
    pub fn wipe(&mut self) {
        (self.open, self.old, self.came, self.wrapped) = (None, None, None, None);
    }

    /// All that is kept is encrypted under the new open key now: the old one goes, and the private half. How many came while
    /// it was locked.
    pub fn settle(&mut self) -> u64 {
        (self.old, self.came) = (None, None);
        std::mem::take(self.numbers.get_mut())
    }

    /// Encrypt `text`, which belongs `at` a place.
    pub fn close(&self, at: &[u8], text: &[u8]) -> Sealed {
        let sealed = self.encrypt(at, text);
        // What is left there would open this one text, or all of them if it isn't locked. A lock can't wipe it later: it
        // reaches the stack of no other thread.
        scrub_stack();
        sealed
    }

    #[inline(never)]
    fn encrypt(&self, at: &[u8], text: &[u8]) -> Sealed {
        let Some(open) = &self.open else {
            let number = self.numbers.fetch_add(1, Ordering::Relaxed);
            let (enc, sealed) = hpke::seal(&self.public, LOCKED_DOMAIN, &numbered(number, at), text);
            return Sealed(Kind::Locked(number, enc, sealed));
        };
        self.encrypt_with(&open.with(|key| Box::new(ChaCha20Poly1305::new(key.into()))), at, text)
    }

    fn encrypt_with(&self, cipher: &ChaCha20Poly1305, at: &[u8], text: &[u8]) -> Sealed {
        let nonce = self.nonces.fetch_add(1, Ordering::Relaxed);
        let sealed =
            cipher.encrypt((&nonce_of(nonce)).into(), Payload { msg: text, aad: at }).expect("memory holds no text too long for it");
        Sealed(Kind::Open(nonce, sealed))
    }

    /// What reads many texts at once. None while locked. It holds a copy of the key: drop it soon.
    #[inline(never)]
    pub fn reader(&self) -> Option<Reader<'_>> {
        let cipher = |key: &Locked<KEY>| key.with(|key| Box::new(ChaCha20Poly1305::new(key.into())));
        Some(Reader { cipher: cipher(self.open.as_ref()?), old: self.old.as_ref().map(cipher), seal: self })
    }

    /// The text of `sealed`, if it belongs `at` this place, nobody changed it, and Chatty is not locked.
    pub fn read(&self, at: &[u8], sealed: &Sealed) -> Option<Zeroizing<Vec<u8>>> {
        self.reader()?.read(at, sealed)
    }
}

/// See [`Seal::reader`].
pub struct Reader<'a> {
    cipher: Box<ChaCha20Poly1305>,
    old: Option<Box<ChaCha20Poly1305>>,
    seal: &'a Seal,
}

/// It leaves no copy of the key on the stack: see [`Seal::close`].
impl Drop for Reader<'_> {
    fn drop(&mut self) {
        scrub_stack();
    }
}

impl Reader<'_> {
    #[inline(never)]
    pub fn read(&self, at: &[u8], sealed: &Sealed) -> Option<Zeroizing<Vec<u8>>> {
        let text = match &sealed.0 {
            Kind::Open(nonce, sealed) => {
                let cipher = if *nonce < self.seal.since { self.old.as_ref()? } else { &self.cipher };
                cipher.decrypt((&nonce_of(*nonce)).into(), Payload { msg: sealed, aad: at }).ok()?
            }
            Kind::Locked(number, enc, sealed) => {
                self.seal.came.as_ref()?.with(|private| hpke::open(private, enc, LOCKED_DOMAIN, &numbered(*number, at), sealed))?
            }
        };
        Some(Zeroizing::new(text))
    }

    /// The same text under the open key of now.
    #[inline(never)]
    pub fn again(&self, at: &[u8], sealed: &Sealed) -> Option<Sealed> {
        let text = self.read(at, sealed)?;
        Some(self.seal.encrypt_with(&self.cipher, at, &text))
    }
}

fn nonce_of(count: u64) -> [u8; NONCE] {
    let mut nonce = [0; NONCE];
    nonce[NONCE - 8..].copy_from_slice(&count.to_be_bytes());
    nonce
}

fn numbered(number: u64, at: &[u8]) -> Vec<u8> {
    [number.to_be_bytes().as_slice(), at].concat()
}

/// RFC 9180, as far as it is needed here: base mode, one text for each key, with
/// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305.
mod hpke {
    use super::*;

    const KEM: &[u8] = b"KEM\x00\x20";
    const SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";

    fn extract(suite: &[u8], salt: &[u8], label: &[u8], secret: &[u8]) -> Hkdf<Sha256> {
        let parts = [b"HPKE-v1", suite, label, secret];
        let mut all = Zeroizing::new(Vec::with_capacity(parts.iter().map(|part| part.len()).sum()));
        parts.iter().for_each(|part| all.extend_from_slice(part));
        Hkdf::new(Some(salt), &all)
    }

    /// The same, where the value itself is needed.
    fn extracted(suite: &[u8], salt: &[u8], label: &[u8], secret: &[u8]) -> Zeroizing<[u8; KEY]> {
        let parts = [b"HPKE-v1", suite, label, secret];
        let mut all = Zeroizing::new(Vec::with_capacity(parts.iter().map(|part| part.len()).sum()));
        parts.iter().for_each(|part| all.extend_from_slice(part));
        Zeroizing::new(Hkdf::<Sha256>::extract(Some(salt), &all).0.into())
    }

    fn expand<const N: usize>(from: &Hkdf<Sha256>, suite: &[u8], label: &[u8], info: &[u8]) -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0u8; N]);
        let length = (N as u16).to_be_bytes();
        from.expand_multi_info(&[&length, b"HPKE-v1", suite, label, info], out.as_mut()).expect("a valid HKDF length");
        out
    }

    /// The key and the nonce for the one text.
    fn schedule(shared: &[u8; KEY], enc: &[u8; KEY], to: &PublicKey, info: &[u8]) -> (ChaCha20Poly1305, Zeroizing<[u8; NONCE]>) {
        let context = [enc.as_slice(), to.as_bytes()].concat();
        let shared: Zeroizing<[u8; KEY]> = expand(&extract(KEM, b"", b"eae_prk", shared), KEM, b"shared_secret", &context);
        let (id, info) = (extracted(SUITE, b"", b"psk_id_hash", b""), extracted(SUITE, b"", b"info_hash", info));
        let context = [&[0], id.as_slice(), info.as_slice()].concat();
        let secret = extract(SUITE, shared.as_slice(), b"secret", b"");
        let key: Zeroizing<[u8; KEY]> = expand(&secret, SUITE, b"key", &context);
        (ChaCha20Poly1305::new((&*key).into()), expand(&secret, SUITE, b"base_nonce", &context))
    }

    #[inline(never)]
    pub fn seal(to: &PublicKey, info: &[u8], aad: &[u8], text: &[u8]) -> ([u8; KEY], Vec<u8>) {
        seal_with(StaticSecret::random(), to, info, aad, text)
    }

    pub fn seal_with(once: StaticSecret, to: &PublicKey, info: &[u8], aad: &[u8], text: &[u8]) -> ([u8; KEY], Vec<u8>) {
        let enc = PublicKey::from(&once).to_bytes();
        let (cipher, nonce) = schedule(once.diffie_hellman(to).as_bytes(), &enc, to, info);
        let sealed = cipher.encrypt((&*nonce).into(), Payload { msg: text, aad }).expect("memory holds no text too long for it");
        (enc, sealed)
    }

    #[inline(never)]
    pub fn open(private: &[u8; KEY], enc: &[u8; KEY], info: &[u8], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let private = StaticSecret::from(*private);
        let shared = private.diffie_hellman(&PublicKey::from(*enc));
        if !shared.was_contributory() {
            return None;
        }
        let (cipher, nonce) = schedule(shared.as_bytes(), enc, &PublicKey::from(&private), info);
        cipher.decrypt((&*nonce).into(), Payload { msg: sealed, aad }).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(seal: &Seal, at: &[u8], sealed: &Sealed) -> Option<String> {
        seal.read(at, sealed).map(|text| String::from_utf8(text.to_vec()).unwrap())
    }

    /// RFC 9180, appendix A.2.1, and the vectors that came with it.
    #[test]
    fn hpke_is_as_the_standard_has_it() {
        let bytes = |text: &str| hex::decode(text).unwrap();
        let key = |text: &str| -> [u8; KEY] { bytes(text).try_into().unwrap() };
        let once = key("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
        let private = key("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
        let public = key("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
        let (info, aad) = (bytes("4f6465206f6e2061204772656369616e2055726e"), bytes("436f756e742d30"));
        let text = bytes("4265617574792069732074727574682c20747275746820626561757479");
        let (enc, sealed) = hpke::seal_with(StaticSecret::from(once), &PublicKey::from(public), &info, &aad, &text);
        assert_eq!(enc, key("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"));
        assert_eq!(hex::encode(&sealed), "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28");
        assert_eq!(hpke::open(&private, &enc, &info, &aad, &sealed), Some(text));
        assert_eq!(hpke::open(&private, &enc, &info, b"else", &sealed), None);
        assert_eq!(hpke::open(&private, &[0; KEY], &info, &aad, &sealed), None, "a weak key");
    }

    #[test]
    fn a_lock_takes_it_all_and_only_your_identity_brings_it_back() {
        let (me, other) = (Identity::generate(), Identity::generate());
        let mut seal = Seal::new();
        let early = seal.close(b"bob", b"before you were there");
        assert!(!seal.lock() && !seal.is_locked(), "nothing could open it again");
        seal.open(&me).unwrap();
        let mut kept = [early, seal.close(b"bob", b"a draft")];
        for round in 0..3 {
            assert!(seal.lock() && seal.lock() && seal.is_locked());
            assert!(kept.iter().all(|kept| read(&seal, b"bob", kept).is_none()));
            let came = [seal.close(b"bob", b"one"), seal.close(b"bob", b"two")];
            assert_eq!(came.each_ref().map(Sealed::number), [Some(0), Some(1)]);
            assert!(read(&seal, b"bob", &came[0]).is_none());
            assert!(seal.open(&other).is_err() && seal.is_locked());
            seal.open(&me).unwrap();
            assert_eq!(read(&seal, b"bob", &came[1]).as_deref(), Some("two"), "round {round}");
            let old = kept.clone();
            kept = kept.map(|kept| seal.reader().unwrap().again(b"bob", &kept).unwrap());
            for kept in [&old, &kept] {
                assert_eq!(read(&seal, b"bob", &kept[0]).as_deref(), Some("before you were there"));
                assert_eq!(read(&seal, b"bob", &kept[1]).as_deref(), Some("a draft"));
            }
            assert_eq!(seal.settle(), 2);
            assert!(old.iter().all(|old| read(&seal, b"bob", old).is_none()), "the old key is gone");
            assert_eq!(read(&seal, b"bob", &kept[1]).as_deref(), Some("a draft"));
            assert!(read(&seal, b"bob", &came[0]).is_none(), "its key is gone");
        }
    }

    #[test]
    fn a_key_that_was_seen_once_opens_nothing_after_the_next_unlock() {
        let me = Identity::generate();
        let mut seal = Seal::new();
        seal.open(&me).unwrap();
        let seen = seal.open.as_ref().unwrap().with(|key| *key);
        let opens = |sealed: &Sealed| {
            let Kind::Open(nonce, sealed) = &sealed.0 else { return false };
            ChaCha20Poly1305::new((&seen).into()).decrypt((&nonce_of(*nonce)).into(), Payload { msg: sealed, aad: b"bob" }).is_ok()
        };
        let before = seal.close(b"bob", b"a draft");
        assert!(opens(&before));
        seal.lock();
        let came = seal.close(b"bob", b"came while locked");
        seal.open(&me).unwrap();
        let mut kept = [&before, &came].map(|sealed| seal.reader().unwrap().again(b"bob", sealed).unwrap()).to_vec();
        seal.settle();
        kept.push(seal.close(b"bob", b"written later"));
        assert!(!kept.iter().any(opens));
        assert!(kept.iter().all(|kept| read(&seal, b"bob", kept).is_some()));
    }

    #[cfg(target_os = "linux")]
    fn half(here: &[u8], inverted: &[u8; KEY]) -> bool {
        inverted.chunks(KEY / 2).any(|half| here.iter().zip(half).all(|(a, b)| *a == !*b))
    }

    /// How often either half of a key is in this process' memory, as far as others could read it. `inverted`, so that
    /// asking puts no copy there.
    #[cfg(target_os = "linux")]
    fn copies(inverted: &[u8; KEY]) -> usize {
        use std::os::unix::fs::FileExt;
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let mut part = vec![0; 1 << 20];
        let mut found = 0;
        for line in maps.lines().filter(|line| line.contains(" rw")) {
            let (from, to) = line.split(' ').next().unwrap().split_once('-').unwrap();
            let (mut at, to) = (u64::from_str_radix(from, 16).unwrap(), u64::from_str_radix(to, 16).unwrap());
            while at < to {
                let size = part.len().min((to - at) as usize);
                // (pages that are hidden or shut can't be read)
                let Ok(read @ 1..) = memory.read_at(&mut part[..size], at) else { break };
                found += part[..read].windows(KEY / 2).step_by(4).filter(|here| half(here, inverted)).count();
                at += read as u64;
            }
        }
        found
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_thread_that_used_the_key_keeps_a_copy_of_it() {
        let mut seal = Seal::new();
        seal.open(&Identity::generate()).unwrap();
        let inverted = seal.open.as_ref().unwrap().with(|key| key.map(|byte| !byte));
        scrub_stack();
        let (used, lock) = (std::sync::Barrier::new(2), std::sync::Barrier::new(2));
        std::thread::scope(|scope| {
            let user = scope.spawn(|| {
                let sealed = seal.close(b"bob", b"hi");
                let read = seal.read(b"bob", &sealed);
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                let registers = crate::hardening::registers();
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                let registers = [0; KEY];
                used.wait();
                lock.wait(); // its stack is there until then
                (read.is_some(), registers.windows(KEY / 2).any(|here| half(here, &inverted)))
            });
            used.wait();
            let copies = copies(&inverted);
            lock.wait();
            assert_eq!(user.join().unwrap(), (true, false), "it could be read, and no register holds the key");
            assert_eq!(copies, 0);
        });
        let copy = std::hint::black_box(Box::new(inverted.map(|byte| !byte)));
        assert!(self::copies(&inverted) > 0, "it would be found");
        drop(copy);
    }

    #[test]
    fn what_was_changed_or_moved_does_not_open() {
        let me = Identity::generate();
        let mut seal = Seal::new();
        seal.open(&me).unwrap();
        let open = seal.close(b"bob", b"hi");
        assert!(read(&seal, b"carol", &open).is_none());
        seal.lock();
        let came = seal.close(b"bob", b"hi");
        seal.open(&me).unwrap();
        assert!(read(&seal, b"carol", &came).is_none());
        for sealed in [open, came] {
            assert_eq!(read(&seal, b"bob", &sealed).as_deref(), Some("hi"));
            let changed = match sealed.0 {
                Kind::Open(nonce, text) => {
                    [Kind::Open(nonce + 1, text.clone()), Kind::Open(nonce, text[1..].to_vec()), Kind::Open(nonce, vec![])]
                }
                Kind::Locked(number, enc, text) => [
                    Kind::Locked(number + 1, enc, text.clone()),
                    Kind::Locked(number, [9; KEY], text.clone()),
                    Kind::Locked(number, enc, vec![]),
                ],
            };
            assert!(changed.into_iter().all(|kind| read(&seal, b"bob", &Sealed(kind)).is_none()));
        }
        // The keys themselves, too.
        seal.lock();
        seal.wrapped.as_mut().unwrap().sealed[0] ^= 1;
        assert_eq!(seal.open(&me), Err(SealError::Changed));
        assert!(seal.is_locked());
    }
}
