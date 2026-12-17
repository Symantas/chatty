// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! On-disk storage for your identity, verified contacts, groups and relay.
//!
//! Layout of the Chatty home directory (`~/.chatty` by default, mode 0700):
//!
//! ```text
//! identity.key   your Ed25519 private key, sealed with your passphrase (0600)
//! store.json     username, public key, contacts, groups and relay (0600),
//!                SIGNED with your identity key
//! store.lock     lets one Chatty process at a time change store.json
//! ```
//!
//! (Windows has no such modes: there the files are as private as the folder
//! they are in, your user profile by default. See the README.)
//!
//! Contacts are *pinned*: once a friend's key is stored, a different key for the
//! same name is refused until the old one is removed on purpose.
//!
//! The signature makes the store tamper-evident. Someone who can write your files
//! but does not know your passphrase cannot swap a friend's key for their own: the
//! edit is detected and the store refuses to load. The signature is only ever
//! checked against your *decrypted* identity, so nothing in the store is readable
//! or changeable before `unlock`.
//!
//! A signature proves the store is yours, not that it is current: an old copy
//! you once signed is still valid. So every save increments a `version` inside
//! the signed data, and a [`RollbackAnchor`] outside `~/.chatty` (the OS keyring)
//! remembers the newest version and hash seen. An older file, or a different
//! file with the same version, is refused until `chatty reanchor`.
//!
//! A lock file (`store.lock`) keeps Chatty processes sharing a home from
//! interleaving: a change is a read-modify-write of store.json and the anchor,
//! and a read compares the two.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::crypto::{self, Identity, PublicIdentity, PRODUCTION_SCRYPT_LOG_N};
use crate::json::{self, Value};
use crate::protocol::{check_server_name, check_username};

const STORE_DOMAIN: &[u8] = b"chatty/store/v1";
const STORE_FIELDS: [&str; 5] = ["username", "public_key", "contacts", "groups", "signature"];
/// Missing from files written by older versions: no version means 0, no relay means none.
const NEWER_FIELDS: [&str; 2] = ["version", "relay"];
const IDENTITY: &str = "identity.key";
const STORE: &str = "store.json";
const LOCK: &str = "store.lock";

/// A key store operation failed (missing, corrupt, tampered or refused).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStoreError(pub String);

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeyStoreError {}

fn err<T>(text: impl Into<String>) -> Result<T, KeyStoreError> {
    Err(KeyStoreError(text.into()))
}

fn check_name(name: &str, what: &str) -> Result<(), KeyStoreError> {
    check_username(what, name).map_err(|_| KeyStoreError(format!("invalid {what} {name:?}: use 1-32 of a-z, 0-9, _")))
}

// --- relays ---------------------------------------------------------------------------

/// Where to chat: a relay's address, and the SHA-256 of its TLS certificate.
///
/// With a `fingerprint` only that exact certificate is accepted (a relay's
/// own self-signed one); without, the relay needs a certificate the system's
/// certificate authorities vouch for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
    /// The relay's name: logins are signed for it.
    pub host: String,
    pub port: u16,
    pub fingerprint: Option<[u8; 32]>,
}

impl Relay {
    pub fn new(host: &str, port: u16, fingerprint: Option<[u8; 32]>) -> Result<Relay, String> {
        if check_server_name("host", host).is_err() {
            return Err(format!("{host:?} is not a lowercase hostname or IP address"));
        }
        if port == 0 {
            return Err("invalid port 0".into());
        }
        Ok(Relay { host: host.to_owned(), port, fingerprint })
    }

    pub fn to_value(&self) -> Value {
        Value::object([
            ("host", Value::str(&self.host)),
            ("port", Value::int(self.port)),
            ("fingerprint", self.fingerprint.map(|f| Value::str(hex::encode(f))).unwrap_or(Value::Null)),
        ])
    }

    pub fn from_value(data: &Value) -> Result<Relay, String> {
        let members = data.as_object().ok_or("not a relay")?;
        let keys: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
        if keys.len() != 3 || !["host", "port", "fingerprint"].iter().all(|k| keys.contains(k)) {
            return Err("not a relay".into());
        }
        let fingerprint = match data.get("fingerprint") {
            Some(Value::Null) => None,
            Some(Value::Str(text)) if text.len() == 64 && text.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) => {
                let mut out = [0u8; 32];
                hex::decode_to_slice(text, &mut out).map_err(|e| e.to_string())?;
                Some(out)
            }
            _ => return Err("fingerprint must be 64 lowercase hex characters".into()),
        };
        let host = data.get("host").and_then(Value::as_str).ok_or("not a relay")?;
        let port = match data.get("port") {
            Some(Value::Int(p)) if (1..=65535).contains(p) => *p as u16,
            _ => return Err("invalid port".into()),
        };
        Relay::new(host, port, fingerprint)
    }
}

impl fmt::Display for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

// --- the store's contents ------------------------------------------------------------

/// The contents of `store.json`, validated.
#[derive(Clone, Debug)]
struct State {
    username: String,
    public_key: PublicIdentity,
    contacts: BTreeMap<String, PublicIdentity>,
    groups: BTreeMap<String, Vec<String>>,
    relay: Option<Relay>,
    /// Incremented by every save.
    version: u64,
}

impl State {
    /// The signed part of the file.
    fn payload(&self) -> Value {
        Value::object([
            ("username", Value::str(&self.username)),
            ("public_key", Value::str(self.public_key.hex())),
            ("contacts", Value::object(self.contacts.iter().map(|(n, k)| (n.clone(), Value::str(k.hex()))))),
            ("groups", Value::object(self.groups.iter().map(|(n, m)| (n.clone(), Value::Array(m.iter().map(Value::str).collect()))))),
            ("relay", self.relay.as_ref().map(Relay::to_value).unwrap_or(Value::Null)),
            ("version", Value::int(self.version)),
        ])
    }

    fn parse(data: &Value) -> Result<State, KeyStoreError> {
        let corrupt = || KeyStoreError("store.json is corrupt".into());
        let username = data.get("username").and_then(Value::as_str).ok_or_else(corrupt)?;
        check_name(username, "username")?;
        let version = match data.get("version") {
            None => 0,
            Some(Value::Int(v)) if *v >= 0 && *v <= u64::MAX as i128 => *v as u64,
            Some(_) => return Err(corrupt()),
        };
        let contact_members = data.get("contacts").and_then(Value::as_object).ok_or_else(corrupt)?;
        let group_members = data.get("groups").and_then(Value::as_object).ok_or_else(corrupt)?;
        let mut contacts = BTreeMap::new();
        for (name, key) in contact_members {
            check_name(name, "contact name")?;
            contacts.insert(name.clone(), parse_key(key)?);
        }
        let mut groups = BTreeMap::new();
        for (name, members) in group_members {
            check_name(name, "group name")?;
            let list = match members {
                Value::Array(list) if !list.is_empty() => list,
                _ => return err(format!("group {name:?} is corrupt")),
            };
            let mut names = Vec::new();
            for member in list {
                let member = member.as_str().ok_or_else(|| KeyStoreError(format!("group {name:?} is corrupt")))?;
                check_name(member, "member name")?;
                names.push(member.to_owned());
            }
            groups.insert(name.clone(), names);
        }
        let relay = match data.get("relay") {
            None | Some(Value::Null) => None,
            Some(value) => Some(Relay::from_value(value).map_err(|_| KeyStoreError("store.json is corrupt: invalid relay".into()))?),
        };
        let public_key = parse_key(data.get("public_key").ok_or_else(corrupt)?)?;
        Ok(State { username: username.to_owned(), public_key, contacts, groups, relay, version })
    }
}

fn parse_key(value: &Value) -> Result<PublicIdentity, KeyStoreError> {
    value
        .as_str()
        .and_then(|text| PublicIdentity::from_hex(text).ok())
        .ok_or_else(|| KeyStoreError("store.json contains an invalid key".into()))
}

/// The bytes the store's signature covers: the domain, then the file's fields
/// (without the signature) as canonical JSON, exactly as earlier versions signed them.
fn signed_bytes(payload: &Value) -> Result<Vec<u8>, KeyStoreError> {
    let text = json::dumps(payload, true).map_err(|_| KeyStoreError("store.json is corrupt".into()))?;
    Ok([STORE_DOMAIN, text.as_bytes()].concat())
}

// --- rollback anchors -------------------------------------------------------------------

/// Remembers the newest `(version, sha256 of store.json)` seen, somewhere
/// that someone who can only write files in the Chatty home cannot roll back.
pub trait RollbackAnchor: Send + Sync {
    /// False: no protection, and the user is told.
    fn available(&self) -> bool {
        true
    }
    /// The anchored `(version, hex digest)`, or None if nothing is anchored yet.
    fn load(&self) -> Result<Option<(u64, String)>, KeyStoreError>;
    /// Replace the anchored value.
    fn store(&self, version: u64, digest: &str) -> Result<(), KeyStoreError>;
}

/// No anchor available: every validly signed store.json is accepted.
pub struct NullAnchor;

impl RollbackAnchor for NullAnchor {
    fn available(&self) -> bool {
        false
    }
    fn load(&self) -> Result<Option<(u64, String)>, KeyStoreError> {
        Ok(None)
    }
    fn store(&self, _: u64, _: &str) -> Result<(), KeyStoreError> {
        Ok(())
    }
}

/// An anchor kept in memory, shared by clones: stands in for the keyring in tests.
#[derive(Clone, Default)]
pub struct MemoryAnchor(pub Arc<Mutex<Option<(u64, String)>>>);

impl RollbackAnchor for MemoryAnchor {
    fn load(&self) -> Result<Option<(u64, String)>, KeyStoreError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn store(&self, version: u64, digest: &str) -> Result<(), KeyStoreError> {
        *self.0.lock().unwrap() = Some((version, digest.to_owned()));
        Ok(())
    }
}

/// The anchor kept in the OS keyring (Keychain, Credential Locker, Secret Service), one per home.
///
/// Protects against restored backups, sync conflicts or a disk image written
/// back. Malware running as you can usually read and write the keyring too.
pub struct KeyringAnchor {
    entry: keyring::Entry,
}

const KEYRING_SERVICE: &str = "chatty-store-anchor";

impl KeyringAnchor {
    pub fn parse_value(value: &str) -> Result<(u64, String), KeyStoreError> {
        let corrupt = || KeyStoreError("the rollback anchor in your OS keyring is corrupt; run 'chatty reanchor'".into());
        let (version, digest) = value.split_once(':').ok_or_else(corrupt)?;
        let canonical = version == "0" || (!version.starts_with('0') && !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()));
        let digest_ok = digest.len() == 64 && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !canonical || !digest_ok {
            return Err(corrupt());
        }
        Ok((version.parse().map_err(|_| corrupt())?, digest.to_owned()))
    }
}

impl RollbackAnchor for KeyringAnchor {
    fn load(&self) -> Result<Option<(u64, String)>, KeyStoreError> {
        match self.entry.get_password() {
            Ok(value) => Self::parse_value(&value).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            // Fail closed, with a readable message.
            Err(e) => err(format!(
                "cannot read the rollback anchor from your OS keyring: {e}. Unlock your keyring and try again \
                 (to go on without rollback protection, at your own risk, set CHATTY_NO_KEYRING=1)"
            )),
        }
    }

    fn store(&self, version: u64, digest: &str) -> Result<(), KeyStoreError> {
        self.entry
            .set_password(&format!("{version}:{digest}"))
            .map_err(|e| KeyStoreError(format!("cannot save the rollback anchor in your OS keyring: {e}")))
    }
}

/// The name a home has in the keyring: its full, resolved path (as earlier versions named it).
fn anchor_name(home: &Path) -> String {
    let resolved = fs::canonicalize(home).unwrap_or_else(|_| std::path::absolute(home).unwrap_or_else(|_| home.to_path_buf()));
    let text = resolved.to_string_lossy().into_owned();
    // Windows' canonical form starts with \\?\, which Python's resolve() did not write.
    text.strip_prefix(r"\\?\").map(str::to_owned).unwrap_or(text)
}

/// The OS keyring if this computer has one, else none.
///
/// Windows (Credential Locker) and macOS (Keychain) always have one; Linux
/// one where a Secret Service runs (GNOME Keyring, KWallet), so a server
/// without a desktop has none. `CHATTY_NO_KEYRING=1` turns it off (tests,
/// or a machine whose keyring is broken); Chatty then warns that rollback
/// protection is off.
///
/// Only a keyring that is *missing* means no anchor. One that is there but
/// fails (locked, its unlock prompt dismissed, a D-Bus timeout) is still the
/// anchor, so reading the store fails closed, as it did in earlier versions:
/// otherwise a passing error would quietly switch rollback protection off,
/// and an old store.json put back in that moment would be accepted.
pub fn default_anchor(home: &Path) -> Box<dyn RollbackAnchor> {
    if std::env::var_os("CHATTY_NO_KEYRING").is_some_and(|v| !v.is_empty()) {
        return Box::new(NullAnchor);
    }
    // keyring's stand-in for platforms without a store keeps nothing: never an anchor.
    use keyring::credential::CredentialPersistence;
    if !matches!(keyring::default::default_credential_builder().persistence(), CredentialPersistence::UntilDelete) {
        return Box::new(NullAnchor);
    }
    let entry = match keyring::Entry::new(KEYRING_SERVICE, &anchor_name(home)) {
        Ok(entry) => entry,
        // The home's path is too long or not valid as a keyring name: nothing to fail closed on.
        Err(_) => return Box::new(NullAnchor),
    };
    match entry.get_password() {
        Err(e) if keyring_missing(&e) => Box::new(NullAnchor), // and the user is told
        _ => Box::new(KeyringAnchor { entry }),
    }
}

/// Whether `error` means that no keyring service exists at all (as opposed to
/// one that exists but refused or failed). On Linux that is: no D-Bus session,
/// or nothing on it provides org.freedesktop.secrets.
pub fn keyring_missing(error: &keyring::Error) -> bool {
    let keyring::Error::PlatformFailure(inner) = error else { return false };
    const MISSING: [&str; 3] = [
        "no secret service provider or dbus session found", // secret-service's Error::Unavailable
        "org.freedesktop.DBus.Error.ServiceUnknown",
        "org.freedesktop.DBus.Error.NameHasNoOwner",
    ];
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(inner.as_ref());
    while let Some(e) = cause {
        let text = e.to_string();
        if MISSING.iter().any(|m| text.contains(m)) {
            return true;
        }
        cause = e.source();
    }
    false
}

// --- the store ---------------------------------------------------------------------------

#[derive(Default)]
struct Unlocked {
    /// Set by create() / unlock(); signs changes.
    identity: Option<Arc<Identity>>,
    /// Its public key; checks the store.
    own_key: Option<PublicIdentity>,
}

type AnchorFactory = Box<dyn Fn(&Path) -> Box<dyn RollbackAnchor> + Send + Sync>;

pub struct KeyStore {
    pub home: PathBuf,
    anchor: OnceLock<Box<dyn RollbackAnchor>>,
    make_anchor: AnchorFactory,
    unlocked: Mutex<Unlocked>,
    kdf_log_n: u8,
}

/// Holds `store.lock` until dropped.
struct LockGuard(Option<File>);

impl Drop for LockGuard {
    fn drop(&mut self) {
        if let Some(file) = self.0.take() {
            // Windows releases the lock of a closed file only "eventually": release it now.
            let _ = file.unlock();
        }
    }
}

impl KeyStore {
    pub fn new(home: impl Into<PathBuf>) -> KeyStore {
        Self::with_anchor_factory(home, Box::new(|home: &Path| default_anchor(home)))
    }

    pub fn with_anchor(home: impl Into<PathBuf>, anchor: Box<dyn RollbackAnchor>) -> KeyStore {
        let store = Self::with_anchor_factory(home, Box::new(|_: &Path| -> Box<dyn RollbackAnchor> { Box::new(NullAnchor) }));
        let _ = store.anchor.set(anchor);
        store
    }

    fn with_anchor_factory(home: impl Into<PathBuf>, make_anchor: AnchorFactory) -> KeyStore {
        KeyStore {
            home: home.into(),
            anchor: OnceLock::new(),
            make_anchor,
            unlocked: Mutex::new(Unlocked::default()),
            kdf_log_n: PRODUCTION_SCRYPT_LOG_N,
        }
    }

    /// The scrypt cost of a new identity file (tests use the cheapest allowed).
    pub fn with_kdf_cost(mut self, log_n: u8) -> KeyStore {
        self.kdf_log_n = log_n;
        self
    }

    fn anchor(&self) -> &dyn RollbackAnchor {
        self.anchor.get_or_init(|| (self.make_anchor)(&self.home)).as_ref()
    }

    /// False when nothing outside `home` remembers the newest store.json.
    pub fn rollback_protected(&self) -> bool {
        self.anchor().available()
    }

    // --- identity -----------------------------------------------------------------

    pub fn exists(&self) -> bool {
        self.home.join(IDENTITY).exists()
    }

    pub fn create(&self, username: &str, passphrase: &[u8]) -> Result<Arc<Identity>, KeyStoreError> {
        check_name(username, "username")?;
        if self.exists() {
            return err(format!("an identity already exists in {}", self.home.display()));
        }
        let identity = Arc::new(Identity::generate());
        let blob = identity.export_encrypted(passphrase, self.kdf_log_n).map_err(|e| KeyStoreError(e.0))?;
        make_private_dir(&self.home).map_err(|e| KeyStoreError(format!("cannot create {}: {e}", self.home.display())))?;
        self.set_unlocked(Some(identity.clone()), Some(*identity.public()));
        let _lock = self.lock(true);
        let state = State {
            username: username.to_owned(),
            public_key: *identity.public(),
            contacts: BTreeMap::new(),
            groups: BTreeMap::new(),
            relay: None,
            version: 0,
        };
        self.save(state)?;
        self.write(IDENTITY, &blob)?; // last: its presence marks a complete store
        Ok(identity)
    }

    /// Decrypt your identity. Required before reading or changing the store.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<Arc<Identity>, KeyStoreError> {
        self.open(passphrase, |store| store.load().map(|_| ())) // checks signature and anchor
    }

    /// Trust the store.json on disk as the newest, e.g. a backup restored on purpose.
    ///
    /// It must still be signed by your identity; only the rollback check is reset.
    pub fn reanchor(&self, passphrase: &[u8]) -> Result<Arc<Identity>, KeyStoreError> {
        self.open(passphrase, |store| {
            let _lock = store.lock(true);
            let (state, digest) = store.verified()?;
            store.anchor().store(state.version, &digest)
        })
    }

    fn open(&self, passphrase: &[u8], check: impl FnOnce(&Self) -> Result<(), KeyStoreError>) -> Result<Arc<Identity>, KeyStoreError> {
        let blob = self.read(IDENTITY)?;
        let identity = Identity::import_encrypted(&blob, passphrase).map_err(|e| {
            KeyStoreError(format!(
                "{e}. Is Caps Lock on, or your keyboard layout (language) not the one you chose the \
                 passphrase with? It must be typed exactly as then; it cannot be recovered."
            ))
        })?;
        let identity = Arc::new(identity);
        self.set_unlocked(Some(identity.clone()), Some(*identity.public()));
        if let Err(e) = check(self) {
            self.set_unlocked(None, None); // a failed unlock must leave nothing trusted
            return Err(e);
        }
        Ok(identity)
    }

    fn set_unlocked(&self, identity: Option<Arc<Identity>>, own_key: Option<PublicIdentity>) {
        let mut unlocked = self.unlocked.lock().unwrap();
        unlocked.identity = identity;
        unlocked.own_key = own_key;
    }

    /// Keep reading and checking the store, but forget the private key.
    ///
    /// For a long-running process that never changes the store (a relay):
    /// changes then need a new `unlock`. The key is wiped from memory once the
    /// last reference to it is gone.
    pub fn drop_private_key(&self) {
        self.unlocked.lock().unwrap().identity = None;
    }

    pub fn has_private_key(&self) -> bool {
        self.unlocked.lock().unwrap().identity.is_some()
    }

    pub fn username(&self) -> Result<String, KeyStoreError> {
        Ok(self.load()?.username)
    }

    /// Your own public key, as recorded in your (verified) store.
    pub fn public_key(&self) -> Result<PublicIdentity, KeyStoreError> {
        Ok(self.load()?.public_key)
    }

    // --- contacts ----------------------------------------------------------------

    pub fn contacts(&self) -> Result<BTreeMap<String, PublicIdentity>, KeyStoreError> {
        Ok(self.load()?.contacts)
    }

    pub fn contact(&self, name: &str) -> Result<Option<PublicIdentity>, KeyStoreError> {
        Ok(self.contacts()?.get(name).copied())
    }

    pub fn add_contact(&self, name: &str, key: PublicIdentity) -> Result<(), KeyStoreError> {
        check_name(name, "contact name")?;
        let _lock = self.lock(true);
        let mut state = self.load_locked()?;
        if name == state.username || key == state.public_key {
            return err("you cannot add yourself as a contact");
        }
        match state.contacts.get(name) {
            Some(existing) if *existing == key => return Ok(()),
            Some(_) => {
                return err(format!(
                    "{name:?} is already stored with a DIFFERENT key. If you have verified \
                     the new key in person, remove the old contact first."
                ))
            }
            None => {}
        }
        if let Some((owner, _)) = state.contacts.iter().find(|(_, k)| **k == key) {
            return err(format!("this key already belongs to contact {owner:?}"));
        }
        state.contacts.insert(name.to_owned(), key);
        self.save(state)
    }

    pub fn remove_contact(&self, name: &str) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true);
        let mut state = self.load_locked()?;
        if state.contacts.remove(name).is_none() {
            return err(format!("no contact named {name:?}"));
        }
        for members in state.groups.values_mut() {
            members.retain(|m| m != name);
        }
        state.groups.retain(|_, members| !members.is_empty());
        self.save(state)
    }

    // --- groups ------------------------------------------------------------------

    pub fn groups(&self) -> Result<BTreeMap<String, Vec<String>>, KeyStoreError> {
        Ok(self.load()?.groups)
    }

    pub fn group(&self, name: &str) -> Result<Option<Vec<String>>, KeyStoreError> {
        Ok(self.groups()?.get(name).cloned())
    }

    pub fn create_group(&self, name: &str, members: &[String]) -> Result<(), KeyStoreError> {
        check_name(name, "group name")?;
        let _lock = self.lock(true);
        let mut state = self.load_locked()?;
        if state.groups.contains_key(name) {
            return err(format!("group {name:?} already exists"));
        }
        let members = verified_members(&state, members)?;
        state.groups.insert(name.to_owned(), members);
        self.save(state)
    }

    pub fn add_group_member(&self, name: &str, member: &str) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true);
        let mut state = self.load_locked()?;
        let Some(current) = state.groups.get(name) else {
            return err(format!("no group named {name:?}"));
        };
        let mut wanted = current.clone();
        wanted.push(member.to_owned());
        let members = verified_members(&state, &wanted)?;
        state.groups.insert(name.to_owned(), members);
        self.save(state)
    }

    // --- relay -------------------------------------------------------------------

    /// The relay you chat on, if one is saved.
    pub fn relay(&self) -> Result<Option<Relay>, KeyStoreError> {
        Ok(self.load()?.relay)
    }

    pub fn set_relay(&self, relay: Option<Relay>) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true);
        let mut state = self.load_locked()?;
        state.relay = relay;
        self.save(state)
    }

    // --- signed store ------------------------------------------------------------

    /// Hold `store.lock` (shared for reading) until the guard is dropped.
    fn lock(&self, exclusive: bool) -> LockGuard {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let Ok(file) = options.open(self.home.join(LOCK)) else {
            return LockGuard(None); // no home yet: reading fails with a clear message anyway
        };
        let locked = if exclusive { file.lock() } else { file.lock_shared() };
        LockGuard(locked.ok().map(|_| file))
    }

    fn load(&self) -> Result<State, KeyStoreError> {
        let _lock = self.lock(false);
        self.load_locked()
    }

    fn load_locked(&self) -> Result<State, KeyStoreError> {
        let (state, digest) = self.verified()?;
        let anchored = self.anchor().load()?;
        if let Some((version, known)) = &anchored {
            if state.version < *version {
                return err(format!(
                    "store.json has been rolled back to an older copy (version {}, but version {version} \
                     was seen before). It may bring back contacts you removed. If you restored it from a \
                     backup on purpose, run 'chatty reanchor'.",
                    state.version
                ));
            }
            if state.version == *version && !crypto::constant_time_eq(digest.as_bytes(), known.as_bytes()) {
                return err(format!(
                    "store.json was replaced by a different copy of version {version}. If you restored it \
                     from a backup on purpose, run 'chatty reanchor'."
                ));
            }
        }
        if anchored.as_ref().is_none_or(|(version, _)| state.version > *version) {
            self.anchor().store(state.version, &digest)?; // e.g. saved just before a crash
        }
        Ok(state)
    }

    /// The store, checked against your identity's signature, and the file's sha256.
    fn verified(&self) -> Result<(State, String), KeyStoreError> {
        let Some(own_key) = self.unlocked.lock().unwrap().own_key else {
            return err("unlock your identity with your passphrase first");
        };
        let raw = self.read(STORE)?;
        let data = json::parse(&raw).map_err(|_| KeyStoreError("store.json is corrupt".into()))?;
        let members = data.as_object().ok_or_else(|| KeyStoreError("store.json is corrupt".into()))?;
        let known = |k: &str| STORE_FIELDS.contains(&k) || NEWER_FIELDS.contains(&k);
        let has = |k: &&str| members.iter().any(|(key, _)| key == k);
        if !STORE_FIELDS.iter().all(has) || !members.iter().all(|(k, _)| known(k)) {
            return err("store.json is corrupt or was modified outside Chatty");
        }
        let payload = Value::Object(members.iter().filter(|(k, _)| k != "signature").cloned().collect());
        // Only your own identity's signature counts. The public key written in the
        // file proves nothing: whoever replaces the file also chooses that key.
        let signature = data.get("signature").and_then(Value::as_str).and_then(|s| hex::decode(s).ok());
        let valid = match (&signature, signed_bytes(&payload)) {
            (Some(sig), Ok(bytes)) => own_key.verify(sig, &bytes).is_ok(),
            _ => false,
        };
        if !valid {
            if payload.get("public_key").and_then(Value::as_str) != Some(own_key.hex().as_str()) {
                return err("store.json is not signed by your identity; it has been replaced");
            }
            return err("store.json was modified outside Chatty (bad signature). Do not trust its \
                 contacts; restore it from a backup or re-add your contacts.");
        }
        Ok((State::parse(&payload)?, hex::encode(crypto::sha256(&raw))))
    }

    fn save(&self, mut state: State) -> Result<(), KeyStoreError> {
        let Some(identity) = self.unlocked.lock().unwrap().identity.clone() else {
            return err("unlock your identity with your passphrase first");
        };
        state.version += 1;
        let payload = state.payload();
        let signature = identity.sign(&signed_bytes(&payload)?);
        let Value::Object(mut members) = payload else { unreachable!() };
        members.push(("signature".into(), Value::str(hex::encode(signature))));
        let blob = json::dumps_pretty(&Value::Object(members)).map_err(|e| KeyStoreError(e.0))?;
        self.write(STORE, blob.as_bytes())?;
        // After the file: a crash in between leaves a newer file, which is accepted.
        self.anchor().store(state.version, &hex::encode(crypto::sha256(blob.as_bytes())))
    }

    // --- file helpers ------------------------------------------------------------

    fn read(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        match fs::read(self.home.join(name)) {
            Ok(data) => Ok(data),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let hint = if self.exists() { "restore it from a backup" } else { "run 'chatty setup' first" };
                err(format!("{name} is missing from {}; {hint}", self.home.display()))
            }
            Err(e) => err(format!("cannot read {name}: {e}")),
        }
    }

    fn write(&self, name: &str, data: &[u8]) -> Result<(), KeyStoreError> {
        write_private(&self.home.join(name), data).map_err(|e| KeyStoreError(format!("cannot write {name}: {e}")))
    }
}

fn verified_members(state: &State, members: &[String]) -> Result<Vec<String>, KeyStoreError> {
    let mut unique: Vec<String> = Vec::new();
    for member in members {
        if !unique.contains(member) {
            unique.push(member.clone()); // de-duplicate, keep order
        }
    }
    if unique.is_empty() {
        return err("a group needs at least one member");
    }
    let unknown: Vec<&str> = unique.iter().filter(|m| !state.contacts.contains_key(*m)).map(String::as_str).collect();
    if !unknown.is_empty() {
        return err(format!("not verified contacts: {}", unknown.join(", ")));
    }
    Ok(unique)
}

/// Make `path` (and its parents) a directory, then make it readable only by you.
pub fn make_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)?;
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

/// Write atomically, readable by the owner only: a new temporary file, synced, then renamed.
pub fn write_private(target: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut tmp_name = target.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = target.with_file_name(tmp_name);
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, target)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::SCRYPT_LOG_N_MIN;

    pub fn store_at(home: &Path, anchor: &MemoryAnchor) -> KeyStore {
        KeyStore::with_anchor(home, Box::new(anchor.clone())).with_kdf_cost(SCRYPT_LOG_N_MIN)
    }

    fn setup() -> (tempfile::TempDir, MemoryAnchor, KeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let anchor = MemoryAnchor::default();
        let store = store_at(&dir.path().join("home"), &anchor);
        store.create("alice", b"secret passphrase").unwrap();
        (dir, anchor, store)
    }

    fn reopen(store: &KeyStore, anchor: &MemoryAnchor) -> KeyStore {
        let fresh = store_at(&store.home, anchor);
        fresh.unlock(b"secret passphrase").unwrap();
        fresh
    }

    fn edit_store(store: &KeyStore, f: impl FnOnce(&mut Vec<(String, Value)>)) {
        let path = store.home.join(STORE);
        let Value::Object(mut members) = json::parse(&fs::read(&path).unwrap()).unwrap() else { panic!() };
        f(&mut members);
        fs::write(&path, json::dumps_pretty(&Value::Object(members)).unwrap()).unwrap();
    }

    fn key() -> PublicIdentity {
        *Identity::generate().public()
    }

    #[derive(Debug)]
    struct Cause(&'static str, Option<Box<Cause>>);
    impl std::fmt::Display for Cause {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Cause {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|c| c as _)
        }
    }

    #[test]
    fn only_a_missing_keyring_switches_rollback_protection_off() {
        let failure = |cause: Cause| keyring::Error::PlatformFailure(Box::new(cause));
        // No keyring here at all: no anchor (and the user is warned).
        assert!(keyring_missing(&failure(Cause("no secret service provider or dbus session found", None))));
        assert!(keyring_missing(&failure(Cause(
            "zbus error",
            Some(Box::new(Cause("org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable", None)))
        ))));
        // A keyring that is there but fails must fail closed, not turn protection off.
        assert!(!keyring_missing(&keyring::Error::NoStorageAccess(Box::new(Cause("SS Error: object locked", None)))));
        assert!(!keyring_missing(&keyring::Error::NoStorageAccess(Box::new(Cause("SS error: prompt dismissed", None)))));
        assert!(!keyring_missing(&failure(Cause("zbus error: org.freedesktop.DBus.Error.NoReply: timed out", None))));
        assert!(!keyring_missing(&keyring::Error::NoEntry));
    }

    #[test]
    fn create_unlock_and_wrong_passphrase() {
        let (_d, anchor, store) = setup();
        assert!(store.exists());
        assert_eq!(store.username().unwrap(), "alice");
        let other = store_at(&store.home, &anchor);
        assert!(other.contacts().is_err()); // nothing readable before unlock
        let e = other.unlock(b"wrong").unwrap_err();
        assert!(e.0.contains("Caps Lock"), "{e}");
        assert!(store.create("alice", b"x").unwrap_err().0.contains("already exists"));
        let fresh = tempfile::tempdir().unwrap();
        assert!(store_at(fresh.path(), &anchor).create("alice", b"").is_err());
        assert!(store_at(fresh.path(), &anchor).create("Alice!", b"pw").is_err());
        assert!(!store_at(fresh.path(), &anchor).exists());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, _a, store) = setup();
        assert_eq!(fs::metadata(&store.home).unwrap().permissions().mode() & 0o777, 0o700);
        for f in [IDENTITY, STORE] {
            assert_eq!(fs::metadata(store.home.join(f)).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn contacts_are_pinned() {
        let (_d, _a, store) = setup();
        let (bob, other) = (key(), key());
        store.add_contact("bob", bob).unwrap();
        store.add_contact("bob", bob).unwrap(); // harmless
        assert_eq!(store.contact("bob").unwrap(), Some(bob));
        assert_eq!(store.contact("nobody").unwrap(), None);
        assert!(store.add_contact("bob", other).unwrap_err().0.contains("DIFFERENT"));
        assert!(store.add_contact("bobby", bob).unwrap_err().0.contains("already belongs"));
        let own = store.public_key().unwrap();
        assert!(store.add_contact("me", own).is_err());
        assert!(store.add_contact("alice", other).is_err());
        store.remove_contact("bob").unwrap();
        store.add_contact("bob", other).unwrap();
        assert!(store.remove_contact("carol").is_err());
    }

    #[test]
    fn groups_follow_contacts() {
        let (_d, _a, store) = setup();
        store.add_contact("bob", key()).unwrap();
        store.add_contact("carol", key()).unwrap();
        store.create_group("friends", &["bob".into(), "bob".into(), "carol".into()]).unwrap();
        assert_eq!(store.group("friends").unwrap().unwrap(), ["bob", "carol"]);
        assert!(store.create_group("friends", &["bob".into()]).is_err());
        assert!(store.create_group("x", &[]).is_err());
        assert!(store.create_group("x", &["dave".into()]).unwrap_err().0.contains("dave"));
        assert!(store.add_group_member("nope", "bob").is_err());
        store.remove_contact("bob").unwrap();
        assert_eq!(store.group("friends").unwrap().unwrap(), ["carol"]);
        store.remove_contact("carol").unwrap();
        assert_eq!(store.group("friends").unwrap(), None);
    }

    #[test]
    fn any_edit_or_re_signing_is_detected() {
        let (_d, anchor, store) = setup();
        let bob = key();
        store.add_contact("bob", bob).unwrap();
        // Swap bob's key.
        let mallory = key();
        edit_store(&store, |m| {
            for (k, v) in m.iter_mut() {
                if k == "contacts" {
                    *v = Value::object([("bob", Value::str(mallory.hex()))]);
                }
            }
        });
        let e = store.contacts().unwrap_err();
        assert!(e.0.contains("bad signature"), "{e}");
        // A whole store made and signed by an attacker.
        let attacker_dir = tempfile::tempdir().unwrap();
        let attacker = store_at(attacker_dir.path(), &MemoryAnchor::default());
        attacker.create("alice", b"attacker").unwrap();
        fs::copy(attacker_dir.path().join(STORE), store.home.join(STORE)).unwrap();
        let e = store_at(&store.home, &anchor).unlock(b"secret passphrase").unwrap_err();
        assert!(e.0.contains("not signed by your identity"), "{e}");
        // Missing signature, unknown field, corrupt JSON.
        let (_d, _a, store) = setup();
        edit_store(&store, |m| m.retain(|(k, _)| k != "signature"));
        assert!(store.contacts().is_err());
        let (_d, _a, store) = setup();
        edit_store(&store, |m| m.push(("extra".into(), Value::int(1))));
        assert!(store.contacts().unwrap_err().0.contains("modified outside"));
        fs::write(store.home.join(STORE), b"{").unwrap();
        assert!(store.contacts().unwrap_err().0.contains("corrupt"));
    }

    #[test]
    fn rollback_is_refused_until_reanchored() {
        let (_d, anchor, store) = setup();
        let old = fs::read(store.home.join(STORE)).unwrap();
        store.add_contact("bob", key()).unwrap();
        store.remove_contact("bob").unwrap();
        fs::write(store.home.join(STORE), &old).unwrap();
        assert!(store.contacts().unwrap_err().0.contains("rolled back"));
        // reanchor trusts the file on disk again (it must still be signed).
        let again = store_at(&store.home, &anchor);
        assert!(again.reanchor(b"wrong").is_err());
        again.reanchor(b"secret passphrase").unwrap();
        assert!(again.contacts().unwrap().is_empty());
    }

    #[test]
    fn a_different_copy_of_the_same_version_is_refused() {
        let (_d, _a, store) = setup();
        store.add_contact("bob", key()).unwrap();
        // Still validly signed (the signature covers the canonical form), but not the file anchored.
        let path = store.home.join(STORE);
        let compact = json::dumps(&json::parse(&fs::read(&path).unwrap()).unwrap(), false).unwrap();
        fs::write(&path, compact).unwrap();
        assert!(store.contacts().unwrap_err().0.contains("different copy"));
    }

    #[test]
    fn versions_count_up_and_survive_reopening() {
        let (_d, anchor, store) = setup();
        store.add_contact("bob", key()).unwrap();
        let fresh = reopen(&store, &anchor);
        assert_eq!(fresh.contacts().unwrap().len(), 1);
        assert_eq!(anchor.load().unwrap().unwrap().0, 2);
        fresh.add_contact("carol", key()).unwrap();
        assert_eq!(anchor.load().unwrap().unwrap().0, 3);
        assert_eq!(store.contacts().unwrap().len(), 2); // changes made elsewhere are seen
    }

    #[test]
    fn without_an_anchor_every_signed_store_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::with_anchor(dir.path(), Box::new(NullAnchor)).with_kdf_cost(SCRYPT_LOG_N_MIN);
        assert!(!store.rollback_protected());
        store.create("alice", b"pw").unwrap();
        let old = fs::read(dir.path().join(STORE)).unwrap();
        store.add_contact("bob", key()).unwrap();
        fs::write(dir.path().join(STORE), old).unwrap();
        assert!(store.contacts().unwrap().is_empty());
    }

    #[test]
    fn keyring_values_are_strict() {
        let digest = "a".repeat(64);
        assert_eq!(KeyringAnchor::parse_value(&format!("12:{digest}")).unwrap(), (12, digest.clone()));
        assert_eq!(KeyringAnchor::parse_value(&format!("0:{digest}")).unwrap().0, 0);
        for bad in [format!("012:{digest}"), format!("-1:{digest}"), format!(":{digest}"), "1:abc".into(), format!("1:{}", "A".repeat(64))]
        {
            assert!(KeyringAnchor::parse_value(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn relay_is_signed_and_validated() {
        let (_d, _a, store) = setup();
        assert_eq!(store.relay().unwrap(), None);
        let relay = Relay::new("relay.example.org", 7878, Some([9; 32])).unwrap();
        store.set_relay(Some(relay.clone())).unwrap();
        assert_eq!(store.relay().unwrap(), Some(relay.clone()));
        assert_eq!(relay.to_string(), "relay.example.org:7878");
        edit_store(&store, |m| {
            for (k, v) in m.iter_mut() {
                if k == "relay" {
                    *v = Relay::new("evil.example.org", 7878, None).unwrap().to_value();
                }
            }
        });
        assert!(store.relay().is_err());
        assert!(Relay::new("Relay.org", 1, None).is_err());
        assert!(Relay::new("relay.org", 0, None).is_err());
    }

    #[test]
    fn a_store_from_before_versions_and_relays_is_accepted() {
        // Written as the first versions of Chatty did: no "version", no "relay".
        let (_d, anchor, store) = setup();
        let identity = store.unlocked.lock().unwrap().identity.clone().unwrap();
        let payload = Value::object([
            ("username", Value::str("alice")),
            ("public_key", Value::str(identity.public().hex())),
            ("contacts", Value::object::<[(&str, Value); 0], &str>([])),
            ("groups", Value::object::<[(&str, Value); 0], &str>([])),
        ]);
        let signature = identity.sign(&signed_bytes(&payload).unwrap());
        let Value::Object(mut members) = payload else { panic!() };
        members.push(("signature".into(), Value::str(hex::encode(signature))));
        fs::write(store.home.join(STORE), json::dumps_pretty(&Value::Object(members)).unwrap()).unwrap();
        *anchor.0.lock().unwrap() = None;
        let fresh = reopen(&store, &anchor);
        assert_eq!(fresh.relay().unwrap(), None);
        fresh.add_contact("bob", key()).unwrap();
        assert_eq!(anchor.load().unwrap().unwrap().0, 1);
    }

    #[test]
    fn reading_goes_on_without_the_private_key() {
        let (_d, _a, store) = setup();
        store.drop_private_key();
        assert!(store.contacts().is_ok());
        assert!(store.add_contact("bob", key()).unwrap_err().0.contains("unlock"));
    }

    #[test]
    fn missing_files_say_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_at(dir.path(), &MemoryAnchor::default());
        assert!(store.unlock(b"x").unwrap_err().0.contains("chatty setup"));
        let (_d, anchor, store) = setup();
        fs::remove_file(store.home.join(STORE)).unwrap();
        assert!(store_at(&store.home, &anchor).unlock(b"secret passphrase").unwrap_err().0.contains("backup"));
    }
}
