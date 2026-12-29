// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! On-disk storage for your identity, verified contacts, groups and relay.
//!
//! Layout of the Chatty home directory (`~/.chatty` by default, mode 0700):
//!
//! ```text
//! identity.key   your Ed25519 private key, sealed with your passphrase and, if it
//!                is tied to this computer, a secret in its keyring (0600)
//! identity.key.old  the one from before, only while a new one takes its place: it is overwritten
//! store.json     username, public key, contacts, groups and relay (0600),
//!                SIGNED with your identity key
//! store.lock     lets one Chatty process at a time change store.json
//! store.last     a copy of the newest store.json (0600): what `chatty reanchor`
//!                compares an older one with
//! ```
//!
//! (Windows has no such modes: there the files are as private as the folder
//! they are in, your user profile by default. See docs/installing.md.)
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

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use zeroize::Zeroizing;

use crate::crypto::{self, DeviceKey, Identity, KeyFile, PublicIdentity, Tie, PRODUCTION_SCRYPT_LOG_N};
use crate::invite::Invite;
use crate::json::{self, Value};
use crate::locked::Locked;
use crate::protocol::{check_server_name, check_username};
use crate::tor_auth::{check_client_key, Access, ClientKey, ClientSecret};
use crate::vault::{default_keeper, DeviceKeeper, NoKeeper, RecoveryCode};

const STORE_DOMAIN: &[u8] = b"chatty/store/v1";
const STORE_FIELDS: [&str; 5] = ["username", "public_key", "contacts", "groups", "signature"];
/// Missing from files written by older versions: no version means 0, no relay
/// means none, no tor means off, no inboxes none, no direct means relay-free
/// mode is off, no watch means that Chatty may look for spy tools, no devices
/// that it may look at devices too if it may look for those, no bridges that Tor
/// is reached without them, no erase that Chatty never erases itself, no client_salt
/// that you have no key yet for finding friends' inboxes, no clients that no friend
/// can find yours. A version of Chatty that does not know a field refuses the
/// file, so an older Chatty never connects without Tor, through a relay, or
/// without your bridges, by mistake. No protection means what [`Protection`] is by default.
const NEWER_FIELDS: [&str; 12] =
    ["version", "relay", "tor", "inboxes", "direct", "watch", "devices", "bridges", "erase", "client_salt", "clients", "protection"];
/// The longest list of bridges, in bytes: far more than anyone has.
pub const MAX_BRIDGES_TEXT: usize = 32 * 1024;
const IDENTITY: &str = "identity.key";
/// The key file from before, while a new one takes its place: until it is overwritten.
pub(crate) const OLD_IDENTITY: &str = "identity.key.old";
const STORE: &str = "store.json";
const LOCK: &str = "store.lock";
const LAST: &str = "store.last";

/// What needs your identity key says this without it. The rest of what was asked for is all right then.
const LOCKED: &str = "unlock your identity with your passphrase first";

/// A key store operation failed: the text says why, the [`Failure`] what kind of failure it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStoreError(pub String, pub Failure);

/// Whether a failure may pass by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The store is missing, corrupt, tampered with, rolled back, or the
    /// request is refused: it stays so until someone acts.
    Refused,
    /// The store could not be read just now (an I/O error, the lock, a locked
    /// OS keyring): trying again later may work. A long-running process
    /// should pause (keep its sessions, admit no one new) rather than act as
    /// if every contact had been removed.
    Unavailable,
}

impl KeyStoreError {
    pub fn refused(text: impl Into<String>) -> KeyStoreError {
        KeyStoreError(text.into(), Failure::Refused)
    }

    pub fn unavailable(text: impl Into<String>) -> KeyStoreError {
        KeyStoreError(text.into(), Failure::Unavailable)
    }

    /// See [`Failure::Unavailable`].
    pub fn is_unavailable(&self) -> bool {
        self.1 == Failure::Unavailable
    }

    /// Your passphrase is all that is missing (see [`KeyStore::drop_private_key`]).
    pub fn is_locked(&self) -> bool {
        self.0 == LOCKED
    }
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeyStoreError {}

fn err<T>(text: impl Into<String>) -> Result<T, KeyStoreError> {
    Err(KeyStoreError::refused(text))
}

fn check_name(name: &str, what: &str) -> Result<(), KeyStoreError> {
    check_username(what, name).map_err(|_| KeyStoreError::refused(format!("invalid {what} {name:?}: use 1-32 of a-z, 0-9, _")))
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
        if crate::tor::is_onion(host) {
            crate::tor::check_onion(host)?;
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
        // Older versions saved an onion name with a dot at its end; Relay::new
        // refuses it, and the rest of the store must stay readable.
        let host = if crate::tor::is_onion(host) { host.trim_end_matches('.') } else { host };
        Relay::new(host, port, fingerprint)
    }

    /// Whether this can be someone's inbox, for relay-free mode: an onion
    /// service (so nobody learns its owner's IP address) with its own
    /// certificate (which is how an inbox is made: `chatty direct on`).
    pub fn check_inbox(&self) -> Result<(), String> {
        if !crate::tor::is_onion(&self.host) {
            return Err(format!("an inbox is a Tor onion service, not {}", self.host));
        }
        if self.fingerprint.is_none() {
            return Err("an inbox comes with its certificate's fingerprint".into());
        }
        Ok(())
    }

    /// Whether this and `other` lead to the same inbox. Each inbox has its own
    /// onion name and its own certificate, so sharing either is enough.
    pub fn same_inbox(&self, other: &Relay) -> bool {
        self.host == other.host || (self.fingerprint.is_some() && self.fingerprint == other.fingerprint)
    }

    fn inbox_from_value(data: &Value) -> Result<Relay, String> {
        let relay = Relay::from_value(data)?;
        relay.check_inbox()?;
        Ok(relay)
    }
}

impl fmt::Display for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// `inboxes` without those that cannot be right, and whose those were.
///
/// An inbox belongs to one person. One that is your own (`own`) is not a
/// contact's: logging in there would replace your own login. Of two contacts
/// with the same one, at least one is wrong, and nothing here says which, so
/// neither is kept: they can still dial you.
pub fn plausible_inboxes(mut inboxes: BTreeMap<String, Relay>, own: Option<&Relay>) -> (BTreeMap<String, Relay>, Vec<String>) {
    let (mut hosts, mut certificates) = (HashMap::new(), HashMap::new());
    for inbox in inboxes.values().chain(own) {
        *hosts.entry(inbox.host.clone()).or_insert(0) += 1;
        *certificates.entry(inbox.fingerprint).or_insert(0) += 1;
    }
    let shared = |inbox: &Relay| hosts[&inbox.host] > 1 || (inbox.fingerprint.is_some() && certificates[&inbox.fingerprint] > 1);
    let left_out: Vec<String> = inboxes.iter().filter(|(_, inbox)| shared(inbox)).map(|(name, _)| name.clone()).collect();
    inboxes.retain(|_, inbox| !shared(inbox));
    (inboxes, left_out)
}

// --- Tor ------------------------------------------------------------------------------

/// Reach relays only through Tor, at this SOCKS5 address.
///
/// Kept in the signed store, like the relay: someone who can only write your
/// files cannot turn Tor off and so learn your IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TorSetting {
    pub socks: SocketAddr,
}

impl TorSetting {
    fn to_value(self) -> Value {
        Value::object([("socks", Value::str(self.socks.to_string()))])
    }

    fn from_value(data: &Value) -> Result<TorSetting, String> {
        let members = data.as_object().ok_or("not a Tor setting")?;
        let socks = match members {
            [(key, Value::Str(text))] if key == "socks" => text,
            _ => return Err("not a Tor setting".into()),
        };
        let parsed: SocketAddr = socks.parse().map_err(|_| "invalid SOCKS address")?;
        // one spelling only, as written
        if parsed.to_string() != *socks {
            return Err("invalid SOCKS address".into());
        }
        Ok(TorSetting { socks: parsed })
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
    /// Only through Tor, if set. Left out of the file when not set, so a store
    /// without it reads (and is signed) exactly as before.
    tor: Option<TorSetting>,
    /// Contacts' inboxes, for relay-free mode: each one a contact's. Left out
    /// of the file when empty.
    inboxes: BTreeMap<String, Relay>,
    /// Relay-free mode is on, with your own inbox here, if set. Left out of
    /// the file when not set.
    direct: Option<Relay>,
    /// You let Chatty look at the other programs on this computer for spy
    /// tools (see `integrity`). In the file only as `false`.
    watch: bool,
    /// You let Chatty look at this computer's devices (see `hardware`). Not in
    /// the file when it is off along with `watch`; versions up to 0.4 can read it only as `true`.
    devices: bool,
    /// The bridges you set, a line each (see `bridges`, which checks them).
    /// Left out of the file when not set.
    bridges: Option<String>,
    /// Random: your key for finding friends' inboxes is made from it and the store's
    /// key ([`KeyStore::client_secret`]), so the secret itself is in no file. Left out of the file when not set.
    client_salt: Option<[u8; 32]>,
    /// The keys your contacts find your inbox with: each one a contact's. Left
    /// out of the file when empty.
    clients: BTreeMap<String, ClientKey>,
    /// You want your keys erased from the disk once a debugger is found on an
    /// open Chatty (see `wipe`). In the file only as `true`.
    erase: bool,
    /// Left out of the file while it is as by default.
    protection: Protection,
    /// Incremented by every save.
    version: u64,
    /// Contacts whose inbox in the file cannot be right (see
    /// [`plausible_inboxes`]), so it is not in `inboxes`. Not in the file: the
    /// next save leaves those inboxes out of it.
    left_out: Vec<String>,
}

/// What you agreed to, and what only you may weaken: all in the signed store, as a
/// variable or an unsigned file could be set by any program of yours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protection {
    /// Your answer to "Turn on protection?". None: you were not asked, or by an
    /// earlier version, which did not write the answer down.
    pub agreed: Option<bool>,
    /// Cover the chats while another window is in front.
    pub cover: bool,
    /// Lock as soon as another window is in front.
    pub lock_away: bool,
    /// Lock the chat window after so many minutes without a key or click. 0: only when told to.
    pub lock_after: u32,
    /// Forget a line so many minutes after you read it. 0: when you lock or leave.
    pub clear_after: u32,
    /// Chatty ran a Tor of its own here: another in its place is not used unseen.
    pub own_tor: bool,
    /// There was a keyring: that there is none any more is worth a warning.
    pub keyring: bool,
}

impl Default for Protection {
    fn default() -> Protection {
        Protection { agreed: None, cover: true, lock_away: false, lock_after: 10, clear_after: 60, own_tor: false, keyring: false }
    }
}

impl Protection {
    /// The longest time that makes sense, in minutes: a week.
    pub const MOST_MINUTES: u32 = 7 * 24 * 60;

    /// Only what is not as by default.
    fn to_value(self) -> Value {
        let usual = Protection::default();
        let mut fields = Vec::new();
        if let Some(agreed) = self.agreed {
            fields.push(("agreed", Value::Bool(agreed)));
        }
        for (name, is, usual) in [("clear_after", self.clear_after, usual.clear_after), ("lock_after", self.lock_after, usual.lock_after)] {
            if is != usual {
                fields.push((name, Value::int(is)));
            }
        }
        for (name, is, usual) in [
            ("cover", self.cover, usual.cover),
            ("keyring", self.keyring, usual.keyring),
            ("lock_away", self.lock_away, usual.lock_away),
            ("own_tor", self.own_tor, usual.own_tor),
        ] {
            if is != usual {
                fields.push((name, Value::Bool(is)));
            }
        }
        Value::object(fields)
    }

    fn from_value(data: &Value) -> Option<Protection> {
        let mut read = Protection::default();
        for (name, value) in data.as_object().filter(|fields| !fields.is_empty())? {
            let minutes = || match value {
                Value::Int(minutes) => u32::try_from(*minutes).ok().filter(|minutes| *minutes <= Self::MOST_MINUTES),
                _ => None,
            };
            let on = || if let Value::Bool(on) = value { Some(*on) } else { None };
            match name.as_str() {
                "agreed" => read.agreed = Some(on()?),
                "clear_after" => read.clear_after = minutes()?,
                "cover" => read.cover = on()?,
                "keyring" => read.keyring = on()?,
                "lock_away" => read.lock_away = on()?,
                "lock_after" => read.lock_after = minutes()?,
                "own_tor" => read.own_tor = on()?,
                _ => return None,
            }
        }
        Some(read)
    }
}

impl State {
    /// A new identity's: nobody, and nothing chosen yet.
    fn new(username: &str, public_key: PublicIdentity) -> State {
        State {
            username: username.to_owned(),
            public_key,
            contacts: BTreeMap::new(),
            groups: BTreeMap::new(),
            relay: None,
            tor: None,
            inboxes: BTreeMap::new(),
            direct: None,
            watch: true,
            devices: true,
            bridges: None,
            client_salt: None,
            clients: BTreeMap::new(),
            erase: false,
            protection: Protection::default(),
            version: 0,
            left_out: Vec::new(),
        }
    }

    /// The signed part of the file.
    fn payload(&self) -> Value {
        let mut fields = vec![
            ("username", Value::str(&self.username)),
            ("public_key", Value::str(self.public_key.hex())),
            ("contacts", Value::object(self.contacts.iter().map(|(n, k)| (n.clone(), Value::str(k.hex()))))),
            ("groups", Value::object(self.groups.iter().map(|(n, m)| (n.clone(), Value::Array(m.iter().map(Value::str).collect()))))),
            ("relay", self.relay.as_ref().map(Relay::to_value).unwrap_or(Value::Null)),
        ];
        if let Some(tor) = self.tor {
            fields.push(("tor", tor.to_value()));
        }
        if !self.inboxes.is_empty() {
            fields.push(("inboxes", Value::object(self.inboxes.iter().map(|(n, r)| (n.clone(), r.to_value())))));
        }
        if let Some(inbox) = &self.direct {
            fields.push(("direct", Value::object([("inbox", inbox.to_value())])));
        }
        if !self.watch {
            fields.push(("watch", Value::Bool(false)));
        }
        if self.devices || self.watch {
            fields.push(("devices", Value::Bool(self.devices)));
        }
        if let Some(bridges) = &self.bridges {
            fields.push(("bridges", Value::str(bridges)));
        }
        if let Some(salt) = &self.client_salt {
            fields.push(("client_salt", Value::str(hex::encode(salt))));
        }
        if !self.clients.is_empty() {
            fields.push(("clients", Value::object(self.clients.iter().map(|(n, key)| (n.clone(), Value::str(hex::encode(key)))))));
        }
        if self.erase {
            fields.push(("erase", Value::Bool(true)));
        }
        if self.protection != Protection::default() {
            fields.push(("protection", self.protection.to_value()));
        }
        fields.push(("version", Value::int(self.version)));
        Value::object(fields)
    }

    fn parse(data: &Value) -> Result<State, KeyStoreError> {
        let corrupt = || KeyStoreError::refused("store.json is corrupt");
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
                let member = member.as_str().ok_or_else(|| KeyStoreError::refused(format!("group {name:?} is corrupt")))?;
                check_name(member, "member name")?;
                names.push(member.to_owned());
            }
            groups.insert(name.clone(), names);
        }
        let relay = match data.get("relay") {
            None | Some(Value::Null) => None,
            Some(value) => Some(Relay::from_value(value).map_err(|_| KeyStoreError::refused("store.json is corrupt: invalid relay"))?),
        };
        let tor = match data.get("tor") {
            None => None,
            Some(value) => {
                Some(TorSetting::from_value(value).map_err(|_| KeyStoreError::refused("store.json is corrupt: invalid Tor setting"))?)
            }
        };
        let mut inboxes = BTreeMap::new();
        if let Some(value) = data.get("inboxes") {
            let bad = || KeyStoreError::refused("store.json is corrupt: invalid inbox");
            // written only when there is one, so an empty list is not ours
            let members = value.as_object().filter(|m| !m.is_empty()).ok_or_else(bad)?;
            for (name, relay) in members {
                if !contacts.contains_key(name) {
                    return Err(bad());
                }
                inboxes.insert(name.clone(), Relay::inbox_from_value(relay).map_err(|_| bad())?);
            }
        }
        let direct = match data.get("direct") {
            None => None,
            Some(value) => {
                let bad = || KeyStoreError::refused("store.json is corrupt: invalid relay-free setting");
                match value.as_object().ok_or_else(bad)? {
                    [(key, inbox)] if key == "inbox" => Some(Relay::inbox_from_value(inbox).map_err(|_| bad())?),
                    _ => return Err(bad()),
                }
            }
        };
        let watch = match data.get("watch") {
            None => true,
            Some(Value::Bool(false)) => false, // written only when off
            Some(_) => return err("store.json is corrupt: invalid watch setting"),
        };
        let devices = match data.get("devices") {
            None => watch, // from before it was on by default, or both are off
            Some(Value::Bool(devices)) => *devices,
            Some(_) => return err("store.json is corrupt: invalid devices setting"),
        };
        let bridges = match data.get("bridges") {
            None => None,
            Some(Value::Str(text)) if plausible_bridges(text) => Some(text.clone()),
            Some(_) => return err("store.json is corrupt: invalid bridges"),
        };
        let bad = || KeyStoreError::refused("store.json is corrupt: invalid key for finding an inbox");
        let client_salt = data.get("client_salt").map(|value| parse_hex(value).ok_or_else(bad)).transpose()?;
        let mut clients = BTreeMap::new();
        if let Some(value) = data.get("clients") {
            for (name, key) in value.as_object().filter(|m| !m.is_empty()).ok_or_else(bad)? {
                let key = parse_hex(key).filter(|key| contacts.contains_key(name) && check_client_key(key).is_ok());
                clients.insert(name.clone(), key.ok_or_else(bad)?);
            }
        }
        let erase = match data.get("erase") {
            None => false,
            Some(Value::Bool(true)) => true, // written only when on
            Some(_) => return err("store.json is corrupt: invalid erase setting"),
        };
        let protection = match data.get("protection") {
            None => Protection::default(),
            Some(value) => {
                Protection::from_value(value).ok_or_else(|| KeyStoreError::refused("store.json is corrupt: invalid protection setting"))?
            }
        };
        let public_key = parse_key(data.get("public_key").ok_or_else(corrupt)?)?;
        // Earlier versions saved any inbox. Refusing the whole file would take every contact away.
        let (inboxes, left_out) = plausible_inboxes(inboxes, direct.as_ref());
        Ok(State {
            username: username.to_owned(),
            public_key,
            contacts,
            groups,
            relay,
            tor,
            inboxes,
            direct,
            watch,
            devices,
            bridges,
            client_salt,
            clients,
            erase,
            protection,
            version,
            left_out,
        })
    }
}

/// Whether `text` can be a list of bridges: lines of plain ASCII, and not too
/// long. What the lines say is for `bridges` to check.
fn plausible_bridges(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_BRIDGES_TEXT && text.bytes().all(|b| b == b'\n' || (b' '..=b'~').contains(&b))
}

fn parse_key(value: &Value) -> Result<PublicIdentity, KeyStoreError> {
    value
        .as_str()
        .and_then(|text| PublicIdentity::from_hex(text).ok())
        .ok_or_else(|| KeyStoreError::refused("store.json contains an invalid key"))
}

/// 32 bytes, written as 64 small hex characters.
fn parse_hex(value: &Value) -> Option<[u8; 32]> {
    let text = value.as_str()?;
    let bytes: [u8; 32] = hex::decode(text).ok()?.try_into().ok()?;
    (hex::encode(bytes) == text).then_some(bytes)
}

/// The bytes the store's signature covers: the domain, then the file's fields
/// (without the signature) as canonical JSON, exactly as earlier versions signed them.
fn signed_bytes(payload: &Value) -> Result<Vec<u8>, KeyStoreError> {
    let text = json::dumps(payload, true).map_err(|_| KeyStoreError::refused("store.json is corrupt"))?;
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
    /// The anchored `(version, hex digest)` of `own`'s store, or None if nothing is anchored yet.
    fn load(&self, own: &PublicIdentity) -> Result<Option<(u64, String)>, KeyStoreError>;
    /// Replace the anchored value.
    fn store(&self, own: &PublicIdentity, version: u64, digest: &str) -> Result<(), KeyStoreError>;
    /// Remove it, for [`crate::wipe`]. False: something that names your identity may be left.
    fn forget(&self) -> Result<bool, KeyStoreError> {
        Ok(true)
    }
}

/// No anchor available: every validly signed store.json is accepted.
pub struct NullAnchor;

impl RollbackAnchor for NullAnchor {
    fn available(&self) -> bool {
        false
    }
    fn load(&self, _: &PublicIdentity) -> Result<Option<(u64, String)>, KeyStoreError> {
        Ok(None)
    }
    fn store(&self, _: &PublicIdentity, _: u64, _: &str) -> Result<(), KeyStoreError> {
        Ok(())
    }
}

/// An anchor kept in memory, shared by clones: stands in for the keyring in tests.
#[derive(Clone, Default)]
pub struct MemoryAnchor(pub Arc<Mutex<Option<(u64, String)>>>);

impl RollbackAnchor for MemoryAnchor {
    fn load(&self, _: &PublicIdentity) -> Result<Option<(u64, String)>, KeyStoreError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn store(&self, _: &PublicIdentity, version: u64, digest: &str) -> Result<(), KeyStoreError> {
        *self.0.lock().unwrap() = Some((version, digest.to_owned()));
        Ok(())
    }
    fn forget(&self) -> Result<bool, KeyStoreError> {
        *self.0.lock().unwrap() = None;
        Ok(true)
    }
}

/// The anchor kept in the OS keyring (Keychain, Credential Locker, Secret Service).
///
/// It is written down twice: under your identity key, which a copy of the store
/// takes along wherever its folder goes, and under the folder's path, the only
/// place earlier versions of Chatty look. With the path alone, an old store.json
/// was accepted once its folder had another name, or was reached by another path.
///
/// Protects against restored backups, sync conflicts or a disk image written
/// back. Malware running as you can usually read and write the keyring too.
pub struct KeyringAnchor {
    /// The home's name in the keyring.
    path: String,
    /// The name it had before it was moved out of the default profile's, and that place (see `crate::profiles`).
    before: Option<(String, PathBuf)>,
    keyring: Box<dyn Keyring>,
}

/// The entries of `KEYRING_SERVICE`.
trait Keyring: Send + Sync {
    fn get(&self, name: &str) -> keyring::Result<Option<String>>;
    fn set(&self, name: &str, value: &str) -> keyring::Result<()>;
    /// Fine if there is no such entry.
    fn remove(&self, name: &str) -> keyring::Result<()>;
}

struct OsKeyring;

impl Keyring for OsKeyring {
    fn get(&self, name: &str) -> keyring::Result<Option<String>> {
        match keyring_entry(KEYRING_SERVICE, name)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn set(&self, name: &str, value: &str) -> keyring::Result<()> {
        keyring_entry(KEYRING_SERVICE, name)?.set_password(value)
    }
    fn remove(&self, name: &str) -> keyring::Result<()> {
        match keyring_entry(KEYRING_SERVICE, name)?.delete_credential() {
            Err(keyring::Error::NoEntry) => Ok(()),
            other => other,
        }
    }
}

pub(crate) const KEYRING_SERVICE: &str = "chatty-store-anchor";

impl KeyringAnchor {
    pub fn parse_value(value: &str) -> Result<(u64, String), KeyStoreError> {
        let corrupt = || KeyStoreError::refused("the rollback anchor in your OS keyring is corrupt; run 'chatty reanchor'");
        let (version, digest) = value.split_once(':').ok_or_else(corrupt)?;
        let canonical = version == "0" || (!version.starts_with('0') && !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()));
        let digest_ok = digest.len() == 64 && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !canonical || !digest_ok {
            return Err(corrupt());
        }
        Ok((version.parse().map_err(|_| corrupt())?, digest.to_owned()))
    }

    fn get(&self, name: &str) -> Result<Option<(u64, String)>, KeyStoreError> {
        match self.keyring.get(name) {
            Ok(value) => value.map(|value| Self::parse_value(&value)).transpose(),
            // Fail closed, with a readable message.
            Err(e) => Err(KeyStoreError::unavailable(format!(
                "cannot read the rollback anchor from your OS keyring: {e}. Unlock your keyring and try again \
                 (to go on without rollback protection, at your own risk, set CHATTY_NO_KEYRING=1)"
            ))),
        }
    }

    fn set(&self, name: &str, version: u64, digest: &str) -> Result<(), KeyStoreError> {
        self.keyring
            .set(name, &format!("{version}:{digest}"))
            .map_err(|e| KeyStoreError::unavailable(format!("cannot save the rollback anchor in your OS keyring: {e}")))
    }

    /// What an earlier version anchored under the name that this home had before it was moved. An entry that is
    /// another identity's says nothing of `own`. One that doesn't say whose it is counts: at worst a store is
    /// refused that could be taken, and never the other way round.
    fn get_before(&self, own: &PublicIdentity) -> Result<Option<(u64, String)>, KeyStoreError> {
        let Some((name, _)) = &self.before else { return Ok(None) };
        // (first whether there is any, as there mostly is none)
        match self.get(name) {
            Ok(None) => Ok(None),
            found => match self.keyring.get(&owner_name(name)) {
                Ok(Some(owner)) if owner != own.hex() => Ok(None),
                _ => found,
            },
        }
    }

    /// The name from before is of no more use once the entries of `own` are written. Not another identity's, nor
    /// one that may be of a home which is in that place now. It may stay, too: an erase finds it.
    fn drop_before(&self, own: &PublicIdentity) {
        let Some((name, place)) = &self.before else { return };
        let ours = match self.keyring.get(&owner_name(name)) {
            Ok(Some(owner)) => owner == own.hex(),
            Ok(None) => matches!(self.keyring.get(name), Ok(Some(_))) && !is_there(&place.join(IDENTITY)),
            Err(_) => false,
        };
        if ours && self.keyring.remove(name).is_ok() {
            let _ = self.keyring.remove(&owner_name(name));
        }
    }
}

/// The name an identity has in the keyring. No path looks like it.
fn identity_name(own: &PublicIdentity) -> String {
    format!("identity:{}", own.hex())
}

/// Where the keyring says whose store is at `path`. Your store is sealed, so
/// without this an erase that has no passphrase could not find the entry of
/// your identity. No path looks like it.
fn owner_name(path: &str) -> String {
    format!("owner:{path}")
}

impl RollbackAnchor for KeyringAnchor {
    fn load(&self, own: &PublicIdentity) -> Result<Option<(u64, String)>, KeyStoreError> {
        let name = identity_name(own);
        let mut known = self.get(&name)?;
        // Only an earlier version was here so far, or was again since.
        for (version, digest) in [self.get(&self.path)?, self.get_before(own)?].into_iter().flatten() {
            if known.as_ref().is_none_or(|(newest, _)| version > *newest) {
                self.set(&name, version, &digest)?;
                known = Some((version, digest));
            }
        }
        Ok(known)
    }

    fn store(&self, own: &PublicIdentity, version: u64, digest: &str) -> Result<(), KeyStoreError> {
        self.set(&identity_name(own), version, digest)?;
        self.set(&self.path, version, digest)?;
        // Only an erase needs this one: nothing depends on it, so it may fail.
        let (owner, identity, own) = (owner_name(&self.path), own, own.hex());
        if !matches!(self.keyring.get(&owner), Ok(Some(known)) if known == own) {
            let _ = self.keyring.set(&owner, &own);
        }
        self.drop_before(identity);
        Ok(())
    }

    /// The owner goes last: cut short, this can be done again.
    fn forget(&self) -> Result<bool, KeyStoreError> {
        let failed = |e| KeyStoreError::unavailable(format!("cannot remove the rollback anchor from your OS keyring: {e}"));
        let owner_of = |name: &str| self.keyring.get(&owner_name(name)).map(|hex| hex.filter(|hex| PublicIdentity::from_hex(hex).is_ok()));
        let mut own = owner_of(&self.path).map_err(failed)?;
        let mut names = vec![&self.path];
        // Nothing here at all: also nothing that could be left.
        let mut nothing = self.keyring.get(&self.path).map_err(failed)?.is_none();
        // It was moved, and nothing was saved since: all is under the name from before. (Unless another home is there.)
        if let Some((name, place)) = &self.before {
            let owner = owner_of(name).map_err(failed)?;
            if own.is_none() || owner.is_none() || own == owner {
                nothing &= self.keyring.get(name).map_err(failed)?.is_none();
                if !is_there(&place.join(IDENTITY)) {
                    names.push(name);
                    own = own.or(owner);
                }
            }
        }
        let own = own.and_then(|hex| PublicIdentity::from_hex(&hex).ok());
        if let Some(own) = &own {
            self.keyring.remove(&identity_name(own)).map_err(failed)?;
        }
        for name in &names {
            self.keyring.remove(name).map_err(failed)?;
        }
        for name in &names {
            self.keyring.remove(&owner_name(name)).map_err(failed)?;
        }
        Ok(own.is_some() || nothing)
    }
}

/// The name a home has in the keyring: its full, resolved path (as earlier versions named it).
fn anchor_name(home: &Path) -> String {
    keyring_name(&fs::canonicalize(home).unwrap_or_else(|_| std::path::absolute(home).unwrap_or_else(|_| home.to_path_buf())))
}

/// The name that [`anchor_name`] gave the home of a profile before it was moved, and that place. It is there no
/// more, so what it was in is resolved instead: the default profile's home, or (if that is erased) the folder around it.
fn name_before(home: &Path) -> Option<(String, PathBuf)> {
    let place = crate::profiles::place_before(home)?;
    let base = place.ancestors().nth(2)?;
    let around = || Some(fs::canonicalize(base.parent()?).ok()?.join(base.file_name()?));
    let resolved = fs::canonicalize(base).ok().or_else(around).or_else(|| std::path::absolute(base).ok())?;
    Some((keyring_name(&resolved.join(place.strip_prefix(base).ok()?)), place))
}

fn keyring_name(resolved: &Path) -> String {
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
    if crate::vault::keyring_off() {
        return Box::new(NullAnchor);
    }
    if !keyring_lasts() {
        return Box::new(NullAnchor);
    }
    let path = anchor_name(home);
    let entry = match keyring_entry(KEYRING_SERVICE, &path) {
        Ok(entry) => entry,
        // The home's path is too long or not valid as a keyring name: nothing to fail closed on.
        Err(_) => return Box::new(NullAnchor),
    };
    match entry.get_password() {
        Err(e) if keyring_missing(&e) => Box::new(NullAnchor), // and the user is told
        _ => Box::new(KeyringAnchor { path, before: name_before(home), keyring: Box::new(OsKeyring) }),
    }
}

/// The entry `name` of `service` in the OS keyring.
pub fn keyring_entry(service: &str, name: &str) -> keyring::Result<keyring::Entry> {
    #[cfg(target_os = "linux")]
    return Ok(crate::secret_service::entry(service, name));
    #[cfg(not(target_os = "linux"))]
    keyring::Entry::new(service, name)
}

/// False where there is only `keyring`'s stand-in for platforms without a store, which keeps nothing.
pub fn keyring_lasts() -> bool {
    use keyring::credential::CredentialPersistence;
    cfg!(target_os = "linux") || matches!(keyring::default::default_credential_builder().persistence(), CredentialPersistence::UntilDelete)
}

/// How secret-service says that (`Error::Unavailable`).
pub(crate) const NO_KEYRING: &str = "no secret service provider or dbus session found";

/// Whether `error` means that no keyring service exists at all (as opposed to
/// one that exists but refused or failed). On Linux that is: no D-Bus session,
/// or nothing on it provides org.freedesktop.secrets.
pub fn keyring_missing(error: &keyring::Error) -> bool {
    let keyring::Error::PlatformFailure(inner) = error else { return false };
    const MISSING: [&str; 3] = [NO_KEYRING, "org.freedesktop.DBus.Error.ServiceUnknown", "org.freedesktop.DBus.Error.NameHasNoOwner"];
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

/// Everything the store holds, as one consistent, verified copy (see [`KeyStore::snapshot`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub username: String,
    /// Your own public key, as recorded in your (verified) store.
    pub public_key: PublicIdentity,
    pub contacts: BTreeMap<String, PublicIdentity>,
    pub groups: BTreeMap<String, Vec<String>>,
    pub relay: Option<Relay>,
    pub tor: Option<TorSetting>,
    /// Contacts' inboxes (relay-free mode), by contact name.
    pub inboxes: BTreeMap<String, Relay>,
    /// Your own inbox, when relay-free mode is on.
    pub direct: Option<Relay>,
    /// Chatty may look at the other programs on this computer for spy tools.
    pub watch: bool,
    /// Chatty may look at this computer's devices.
    pub devices: bool,
    /// The bridges Tor is reached through, a line each, if you set any.
    pub bridges: Option<String>,
    /// What your key for finding friends' inboxes is made from, once you have one.
    pub client_salt: Option<[u8; 32]>,
    /// The keys your contacts find your inbox with, by contact name. A contact
    /// whose code is from before there were such keys has none, and cannot find it.
    pub clients: BTreeMap<String, ClientKey>,
    /// Your keys are erased once a debugger is found on an open Chatty.
    pub erase: bool,
    /// What you agreed to, and how the chat window looks after itself.
    pub protection: Protection,
    /// Counts the store's changes; only ever goes up.
    pub version: u64,
}

impl Snapshot {
    fn of(state: &State) -> Snapshot {
        Snapshot {
            username: state.username.clone(),
            public_key: state.public_key,
            contacts: state.contacts.clone(),
            groups: state.groups.clone(),
            relay: state.relay.clone(),
            tor: state.tor,
            inboxes: state.inboxes.clone(),
            direct: state.direct.clone(),
            watch: state.watch,
            devices: state.devices,
            bridges: state.bridges.clone(),
            client_salt: state.client_salt,
            clients: state.clients.clone(),
            erase: state.erase,
            protection: state.protection,
            version: state.version,
        }
    }

    /// The key of `name` if it may chat with you: you, or a verified contact.
    pub fn member(&self, name: &str) -> Option<PublicIdentity> {
        if name == self.username {
            Some(self.public_key)
        } else {
            self.contacts.get(name).copied()
        }
    }
}

#[derive(Default)]
struct Unlocked {
    /// Set by create() / unlock(); signs changes.
    identity: Option<Arc<Identity>>,
    /// Its public key; checks the store.
    own_key: Option<PublicIdentity>,
    /// Seals and opens store.json; kept after `drop_private_key`.
    store_key: Option<Arc<Locked<32>>>,
    /// Your invite code as it was made last; kept too.
    invite: Option<Invite>,
}

/// The last verified store, and what the file looked like then.
#[derive(Clone)]
struct Cached {
    stamp: FileStamp,
    digest: [u8; 32],
    snapshot: Arc<Snapshot>,
    /// When the rollback anchor was last compared.
    checked: std::time::Instant,
}

/// How long a verified store is trusted without asking the rollback anchor again.
const RECHECK: std::time::Duration = std::time::Duration::from_secs(1);
/// How long it stays in use without asking, while the store cannot be read:
/// each time may put your keyring's prompt on the screen.
const RETRY: std::time::Duration = std::time::Duration::from_secs(30);

type AnchorFactory = Box<dyn Fn(&Path) -> Box<dyn RollbackAnchor> + Send + Sync>;

pub struct KeyStore {
    pub home: PathBuf,
    anchor: OnceLock<Box<dyn RollbackAnchor>>,
    make_anchor: AnchorFactory,
    /// Holds the secret that identity.key is tied to; looked for when first needed.
    keeper: OnceLock<Box<dyn DeviceKeeper>>,
    unlocked: Mutex<Unlocked>,
    kdf_log_n: u8,
    cache: Mutex<Option<Cached>>,
    /// The newest `(version, digest)` this process has seen: anything older is
    /// refused even without a rollback anchor (unless the anchor vouches for it).
    newest_seen: Mutex<Option<(u64, String)>>,
    /// The store cannot be read just now: `cache` is used instead, and you were told.
    behind: AtomicBool,
    /// Problems found and fixed while opening the store, for the user (see [`KeyStore::take_warnings`]).
    warnings: Mutex<Vec<String>>,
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

    /// With this anchor and, unless [`KeyStore::with_keeper`] gives one, no keeper: never your keyring.
    pub fn with_anchor(home: impl Into<PathBuf>, anchor: Box<dyn RollbackAnchor>) -> KeyStore {
        let store = Self::with_anchor_factory(home, Box::new(|_: &Path| -> Box<dyn RollbackAnchor> { Box::new(NullAnchor) }));
        let _ = store.anchor.set(anchor);
        store.with_keeper(Box::new(NoKeeper))
    }

    pub fn with_keeper(mut self, keeper: Box<dyn DeviceKeeper>) -> KeyStore {
        self.keeper = OnceLock::from(keeper);
        self
    }

    fn with_anchor_factory(home: impl Into<PathBuf>, make_anchor: AnchorFactory) -> KeyStore {
        KeyStore {
            home: home.into(),
            anchor: OnceLock::new(),
            make_anchor,
            keeper: OnceLock::new(),
            unlocked: Mutex::new(Unlocked::default()),
            kdf_log_n: PRODUCTION_SCRYPT_LOG_N,
            cache: Mutex::new(None),
            newest_seen: Mutex::new(None),
            behind: AtomicBool::new(false),
            warnings: Mutex::new(Vec::new()),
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

    fn keeper(&self) -> &dyn DeviceKeeper {
        self.keeper.get_or_init(default_keeper).as_ref()
    }

    /// False when nothing outside `home` remembers the newest store.json.
    pub fn rollback_protected(&self) -> bool {
        self.anchor().available()
    }

    /// What was found wrong (and fixed) while unlocking, such as a key file
    /// other users could read; each is returned once. Show them to the user.
    pub fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.lock().unwrap())
    }

    fn warn(&self, text: String) {
        let mut warnings = self.warnings.lock().unwrap();
        if !warnings.contains(&text) {
            warnings.push(text);
        }
    }

    // --- identity -----------------------------------------------------------------

    pub fn exists(&self) -> bool {
        self.home.join(IDENTITY).exists()
    }

    /// Whether [`KeyStore::create`] can make an identity here, else why not.
    ///
    /// Not if there is one, nor if only its key is missing: a new identity's
    /// store.json would take the place of your contact list, which opens again
    /// once the key is back.
    pub fn can_create(&self) -> Result<(), KeyStoreError> {
        if self.exists() {
            return err(format!("an identity already exists in {}", self.home.display()));
        }
        if is_there(&self.home.join(STORE)) && !self.setup_was_cut_short() {
            return err(format!(
                "{IDENTITY} is missing from {home}, but your contact list ({STORE}) is still there, and only that key opens it. \
                 Nothing was changed. Put {IDENTITY} back from a backup. If you have none, the list cannot be opened any more: \
                 move {STORE} out of that folder, then set up again as someone new",
                home = self.home.display()
            ));
        }
        Ok(())
    }

    /// Whether store.json is only the first one of a setup that ended before it
    /// wrote the key: still at version 1, and too short to name anyone. (One
    /// from before versions may be at version 1 with contacts in it.)
    fn setup_was_cut_short(&self) -> bool {
        let Ok(raw) = self.read(STORE) else { return false };
        let first = json::parse(&raw).is_ok_and(|data| data.get("sealed").is_some() && data.get("version") == Some(&Value::Int(1)));
        // The longest name makes it 31 characters longer than the shortest; a contact's key alone is 64.
        let identity = Identity::generate();
        let longest = State { version: 1, ..State::new(&"a".repeat(32), *identity.public()) };
        first && sign_and_seal(&longest, &identity, &store_key(&identity)).is_ok_and(|longest| raw.len() <= longest.len())
    }

    /// Move what an earlier identity left out of a new one's way, never over
    /// another file. The caller holds the lock.
    fn set_aside_leftovers(&self) -> Result<(), KeyStoreError> {
        for name in [STORE, LAST] {
            let path = self.home.join(name);
            if !is_there(&path) {
                continue;
            }
            let free = (1..=u32::MAX).map(|n| format!("{name}.old{n}")).find(|new| !is_there(&self.home.join(new)));
            let new = free.ok_or_else(|| KeyStoreError::refused(format!("cannot move the old {name} aside")))?;
            fs::rename(&path, self.home.join(&new))
                .map_err(|e| KeyStoreError::refused(format!("cannot move the old {name} aside, to {new}: {e}")))?;
            self.warn(format!("an earlier setup left {name} in {}: it is now called {new}", self.home.display()));
        }
        Ok(())
    }

    /// Make a new identity, and its store: see [`KeyStore::can_create`]. The passphrase alone opens it.
    pub fn create(&self, username: &str, passphrase: &[u8]) -> Result<Arc<Identity>, KeyStoreError> {
        self.create_tied(username, passphrase, None)
    }

    /// As [`KeyStore::create`], but tied to this computer with `device`, from [`KeyStore::new_device`].
    pub fn create_tied(&self, username: &str, passphrase: &[u8], device: Option<&DeviceKey>) -> Result<Arc<Identity>, KeyStoreError> {
        check_name(username, "username")?;
        self.can_create()?;
        let identity = Arc::new(Identity::generate());
        let blob = self.seal_key(&identity, passphrase, device)?;
        make_private_dir(&self.home).map_err(|e| KeyStoreError::refused(format!("cannot create {}: {e}", self.home.display())))?;
        let _lock = self.lock(true)?;
        // Again, holding the lock: another Chatty may have created one meanwhile.
        self.can_create()?;
        self.set_aside_leftovers()?;
        self.set_unlocked(Some(identity.clone()));
        let state = State::new(username, *identity.public());
        let created = self.save(state).and_then(|()| {
            // Last, and never over another: its presence marks a complete store.
            write_private_new(&self.home.join(IDENTITY), &blob).map_err(|e| match e.kind() {
                ErrorKind::AlreadyExists => KeyStoreError::refused(format!("an identity already exists in {}", self.home.display())),
                _ => KeyStoreError::refused(format!("cannot write {IDENTITY}: {e}")),
            })
        });
        if let Err(e) = created {
            self.set_unlocked(None);
            return Err(e);
        }
        Ok(identity)
    }

    /// Decrypt your identity. Required before reading or changing the store.
    ///
    /// Checks first that the home and its files are yours and private (fixing
    /// their permissions, with a warning: see [`KeyStore::take_warnings`]),
    /// and that no debugger is attached. A store.json from before stores were
    /// sealed is sealed now.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<Arc<Identity>, KeyStoreError> {
        self.open(passphrase, |store| {
            let state = store.load()?; // checks signature and anchor
            store.warn_left_out(&state);
            Ok(())
        })
    }

    fn warn_left_out(&self, state: &State) {
        if !state.left_out.is_empty() {
            self.warn(format!(
                "no inbox is used for {}: the one saved was your own, or the same for two contacts. Ask them for their invite \
                 codes again, and check them on a call",
                state.left_out.join(" and ")
            ));
        }
    }

    /// Seal your identity under `passphrase`, the whole of it, instead of `before`: how an
    /// older Chatty saved it, with characters missing.
    pub fn reseal(&self, before: &[u8], passphrase: &[u8]) -> Result<(), KeyStoreError> {
        self.change_passphrase(before, passphrase)?;
        self.warn("your passphrase was saved without the characters you type with AltGr, such as @. It is saved in full now".into());
        Ok(())
    }

    /// Seal your identity under `passphrase` instead of `before`. A recovery code stays as it is.
    pub fn change_passphrase(&self, before: &[u8], passphrase: &[u8]) -> Result<(), KeyStoreError> {
        crate::hardening::refuse_debugger().map_err(KeyStoreError::refused)?;
        self.check_home()?;
        let _lock = self.lock(true)?;
        let file = self.key_file()?;
        let device = file.tie().map(|tie| self.device_key(tie)).transpose()?;
        self.replace_key(&file, before, device.as_ref(), passphrase, device.as_ref())
    }

    // --- tied to this computer -----------------------------------------------------

    /// Whether opening identity.key takes a secret of the computer it was made on.
    pub fn is_tied(&self) -> Result<bool, KeyStoreError> {
        Ok(self.key_file()?.tie().is_some())
    }

    /// Whether this computer has a keyring, to tie your key to.
    pub fn can_tie(&self) -> bool {
        self.keeper().available()
    }

    /// Make a secret for this computer, and the recovery code that brings it
    /// back. The keyring has it once this returns, and gave it back: a code is
    /// only ever shown for a secret that is safely kept. Nothing uses it before
    /// [`KeyStore::tie`] or [`KeyStore::create_tied`].
    pub fn new_device(&self) -> Result<(DeviceKey, RecoveryCode), KeyStoreError> {
        crate::hardening::refuse_debugger().map_err(KeyStoreError::refused)?;
        let code = RecoveryCode::generate();
        let device = DeviceKey::generate(&code).map_err(|e| KeyStoreError::refused(e.0))?;
        self.keep(&device)?;
        Ok((device, code))
    }

    /// Forget a secret from [`KeyStore::new_device`] that was not used after all.
    pub fn discard_device(&self, device: &DeviceKey) {
        // The file counts, not the caller: without its secret it would need the recovery code.
        let used = self.exists() && !self.key_file().is_ok_and(|file| file.tie().is_none_or(|tie| tie.name() != device.name()));
        if !used {
            let _ = self.keeper().forget(&device.name());
        }
    }

    /// Tie your key to this computer with `device`, from [`KeyStore::new_device`]:
    /// from now on it takes the passphrase and this computer's secret, or the
    /// recovery code in place of the secret. One that was tied already gets the
    /// new secret, and its old recovery code no longer works.
    ///
    /// At every moment either the old file and its secret are there, or the new ones.
    pub fn tie(&self, passphrase: &[u8], device: &DeviceKey) -> Result<(), KeyStoreError> {
        crate::hardening::refuse_debugger().map_err(KeyStoreError::refused)?;
        self.check_home()?;
        let _lock = self.lock(true)?;
        let file = self.key_file()?;
        let before = file.tie().map(|tie| self.device_key(tie)).transpose()?;
        self.keep(device)?;
        self.replace_key(&file, passphrase, before.as_ref(), passphrase, Some(device))?;
        if let Some(before) = before.filter(|before| before.name() != device.name()) {
            let _ = self.keeper().forget(&before.name()); // left behind, it opens nothing that is still here
        }
        Ok(())
    }

    /// Open your key without this computer's secret, with the recovery code in
    /// its place, and give the secret to this computer's keyring. The file stays as it is.
    ///
    /// `untie`: for a computer without a keyring. Then the file is changed, and
    /// the passphrase alone opens it.
    pub fn recover(&self, code: &RecoveryCode, passphrase: &[u8], untie: bool) -> Result<(), KeyStoreError> {
        crate::hardening::refuse_debugger().map_err(KeyStoreError::refused)?;
        self.check_home()?;
        let _lock = self.lock(true)?;
        let file = self.key_file()?;
        let Some(tie) = file.tie() else { return err("your key is not tied to a computer: your passphrase alone opens it") };
        let device = DeviceKey::recover(tie, code).map_err(|e| KeyStoreError::refused(e.0))?;
        if untie {
            return self.replace_key(&file, passphrase, Some(&device), passphrase, None);
        }
        self.open_key(&file, passphrase, Some(&device))?;
        self.keep(&device)
    }

    /// Give `device`'s secret to the keyring, and see that it has it.
    fn keep(&self, device: &DeviceKey) -> Result<(), KeyStoreError> {
        let kept = |found: Option<crypto::DeviceSecret>| {
            found.is_some_and(|secret| crypto::constant_time_eq(secret.as_slice(), device.secret().as_slice()))
        };
        // (one that is damaged is replaced too)
        if self.keeper().get(&device.name()).is_ok_and(kept) {
            return Ok(());
        }
        self.keeper().set(&device.name(), device.secret())?;
        if !kept(self.keeper().get(&device.name())?) {
            return err("your OS keyring did not keep what was saved in it");
        }
        Ok(())
    }

    /// What identity.key is tied to, with the secret from this computer's keyring.
    fn device_key(&self, tie: &Tie) -> Result<DeviceKey, KeyStoreError> {
        if !self.keeper().available() {
            return err(
                "your key is tied to the keyring of the computer it was made on, and no keyring was found here. On that computer, \
                 open Chatty on its desktop (not over SSH, nor with CHATTY_NO_KEYRING set). Anywhere else, run 'chatty recover': it \
                 takes your recovery code and your passphrase",
            );
        }
        match self.keeper().get(&tie.name())? {
            Some(secret) => Ok(DeviceKey::new(tie.clone(), secret)),
            None => err("your key is tied to a computer, and this one's keyring does not have its secret: either the files came from \
                 another computer, or the keyring was emptied. Run 'chatty recover': it takes your recovery code and your passphrase"),
        }
    }

    fn key_file(&self) -> Result<KeyFile, KeyStoreError> {
        KeyFile::parse(&self.read(IDENTITY)?)
            .map_err(|_| KeyStoreError::refused(format!("{IDENTITY} is damaged, or a newer Chatty made it: restore it from a backup")))
    }

    fn open_key(&self, file: &KeyFile, passphrase: &[u8], device: Option<&DeviceKey>) -> Result<Identity, KeyStoreError> {
        let identity = file.open(passphrase, device.map(DeviceKey::secret));
        crate::hardening::scrub_stack(); // scrypt's and the decryption's leftovers
        identity.map_err(|e| {
            KeyStoreError::refused(format!(
                "{e}. Is Caps Lock on, or your keyboard layout (language) not the one you chose the \
                 passphrase with? It must be typed exactly as then; it cannot be recovered."
            ))
        })
    }

    fn seal_key(&self, identity: &Identity, passphrase: &[u8], device: Option<&DeviceKey>) -> Result<Vec<u8>, KeyStoreError> {
        let blob = identity.export(passphrase, device, self.kdf_log_n);
        crate::hardening::scrub_stack();
        blob.map_err(|e| KeyStoreError::refused(e.0))
    }

    /// Write identity.key anew, sealed another way. The caller holds the lock.
    /// The new file is opened once before it takes the old one's place.
    fn replace_key(
        &self,
        file: &KeyFile,
        before: &[u8],
        old: Option<&DeviceKey>,
        passphrase: &[u8],
        new: Option<&DeviceKey>,
    ) -> Result<(), KeyStoreError> {
        let identity = self.open_key(file, before, old)?;
        let blob = self.seal_key(&identity, passphrase, new)?;
        let opens = KeyFile::parse(&blob).map_err(|e| KeyStoreError::refused(e.0)).and_then(|file| self.open_key(&file, passphrase, new));
        if !opens.is_ok_and(|again| again.public() == identity.public()) {
            return err("the new key file did not open, so the old one stays. Try again");
        }
        if is_erased(&self.home) {
            return Err(KeyStoreError::unavailable("Chatty is being erased"));
        }
        let replaced = replace_and_overwrite(&self.home.join(IDENTITY), &self.home.join(OLD_IDENTITY), &blob, &mut || Ok(()));
        match replaced.map_err(|e| KeyStoreError::unavailable(format!("cannot write {IDENTITY}: {e}")))? {
            Overwritten::Yes => {}
            Overwritten::OtherName => self.warn(format!(
                "the key file from before has another name somewhere, as some backups give it, so it was left as it is. Whoever \
                 has it and what opened it until now can open your key: look for copies of {IDENTITY}"
            )),
            Overwritten::No(why) => self.warn(format!(
                "the key file from before could not be overwritten ({why}). Whoever finds it on the raw disk, and has what opened \
                 it until now, can open your key"
            )),
        }
        Ok(())
    }

    /// Overwrite the key file from before, if a power cut left it. It opens nothing here, so this may wait for another time.
    fn finish_replacing(&self) {
        let old = self.home.join(OLD_IDENTITY);
        if is_there(&old) && !is_erased(&self.home) {
            if let Ok(_lock) = self.lock(true) {
                let _ = overwrite_and_remove(&old, &mut || Ok(()));
            }
        }
    }

    /// Trust the store.json on disk as the newest, e.g. a backup restored on
    /// purpose. What that changes is told afterwards, in the warnings; to ask
    /// first, use [`KeyStore::reanchor_if`].
    pub fn reanchor(&self, passphrase: &[u8]) -> Result<Arc<Identity>, KeyStoreError> {
        self.reanchor_if(passphrase, |restored| {
            self.warn(restored.to_string());
            true
        })
    }

    /// Trust the store.json on disk as the newest, if `agree` does, which is
    /// shown what that changes.
    ///
    /// It must still be signed by your identity; only the rollback check is
    /// passed over. It is saved again as a version newer than any seen, so every
    /// older copy stays refused: the anchor never goes back.
    pub fn reanchor_if(&self, passphrase: &[u8], agree: impl FnOnce(&Restored) -> bool) -> Result<Arc<Identity>, KeyStoreError> {
        self.open(passphrase, |store| {
            let (restored, digest) = {
                let _lock = store.lock(false)?;
                let (state, digest, _) = store.verified()?;
                (store.compare(&state, &digest)?, digest)
            };
            // Without the lock: the answer may take a while.
            if !agree(&restored) {
                return err("nothing changed");
            }
            let _lock = store.lock(true)?;
            let (mut state, now, _) = store.verified()?;
            if now != digest {
                return err("store.json changed while you were asked, so nothing was done. Try again");
            }
            // Asked again: another Chatty may have saved a newer one meanwhile.
            let newest = store.newest_known(&state.public_key)?.map_or(0, |(version, _)| version);
            // No number is left above an absurd one, which no Chatty saved: then the file's own counts.
            if newest < u64::MAX / 2 {
                state.version = state.version.max(newest);
            }
            // Your signature says that this one existed, even where the anchor is damaged or missed it.
            state.version = state.version.max(store.last_copy().map_or(0, |(last, _)| last.version));
            store.warn_left_out(&state);
            store.save(state)
        })
    }

    /// The newest `(version, digest)` that the anchor or this process has seen.
    fn newest_known(&self, own: &PublicIdentity) -> Result<Option<(u64, String)>, KeyStoreError> {
        let anchored = match self.anchor().load(own) {
            Err(e) if !e.is_unavailable() => None, // a damaged anchor: 'chatty reanchor' is the way out
            anchored => anchored?,
        };
        let seen = self.newest_seen.lock().unwrap().clone();
        Ok(anchored.into_iter().chain(seen).max_by_key(|(version, _)| *version))
    }

    /// What trusting `state`, whose file has this `digest`, would change.
    fn compare(&self, state: &State, digest: &str) -> Result<Restored, KeyStoreError> {
        let newest = self.newest_known(&state.public_key)?;
        let last = self.last_copy().filter(|(last, copy)| match &newest {
            Some((version, known)) => last.version > *version || (last.version == *version && copy == known),
            None => last.version > state.version || copy == digest,
        });
        let last = match last {
            Some((last, _)) => Some(last),
            None => newest.filter(|(_, known)| known == digest).map(|_| state.clone()), // it is the newest itself
        };
        let restored = Snapshot::of(state);
        Ok(match last {
            Some(last) => Restored { compared: true, lines: changes(&Snapshot::of(&last), &restored) },
            None => Restored { compared: false, lines: contents(&restored) },
        })
    }

    /// [`LAST`], verified as store.json is, and its digest. None: missing or not yours.
    fn last_copy(&self) -> Option<(State, String)> {
        let (raw, _) = read_private(&self.home.join(LAST)).ok()?;
        self.verify_raw(&raw).ok().map(|(state, digest, _)| (state, digest))
    }

    /// Bring [`LAST`] up to date, where an earlier version of Chatty saved
    /// store.json. Only a help for later, so a failure is not one of unlocking.
    ///
    /// A newer one is kept, and told: without an anchor, only it shows that
    /// store.json is an old copy.
    fn refresh_last(&self) {
        let same = || {
            let read = |name| read_private(&self.home.join(name)).ok().map(|(raw, _)| raw);
            read(STORE) == read(LAST)
        };
        if same() {
            return;
        }
        let Ok(_lock) = self.lock(true) else { return };
        let (Ok(raw), Ok(state)) = (self.read(STORE), self.load_locked()) else { return };
        if self.last_copy().is_some_and(|(last, _)| last.version > state.version) {
            self.warn(
                "store.json is older than the last one saved here, so it may bring back contacts you removed. Run 'chatty reanchor' \
                 to see what is different. If you did not restore a backup, someone may have put back an old copy"
                    .into(),
            );
        } else {
            let _ = self.write(LAST, &raw);
        }
    }

    fn open(&self, passphrase: &[u8], check: impl FnOnce(&Self) -> Result<(), KeyStoreError>) -> Result<Arc<Identity>, KeyStoreError> {
        crate::hardening::refuse_debugger().map_err(KeyStoreError::refused)?;
        self.check_home()?;
        let file = self.key_file()?;
        let device = file.tie().map(|tie| self.device_key(tie)).transpose()?;
        let identity = Arc::new(self.open_key(&file, passphrase, device.as_ref())?);
        self.set_unlocked(Some(identity.clone()));
        if let Err(e) = check(self).and_then(|()| self.seal_if_plain()) {
            self.set_unlocked(None); // a failed unlock must leave nothing trusted
            return Err(e);
        }
        self.refresh_last();
        self.finish_replacing();
        Ok(identity)
    }

    fn set_unlocked(&self, identity: Option<Arc<Identity>>) {
        let mut unlocked = self.unlocked.lock().unwrap();
        unlocked.own_key = identity.as_ref().map(|i| *i.public());
        unlocked.store_key = identity.as_ref().map(|i| Arc::new(store_key(i)));
        unlocked.identity = identity;
        unlocked.invite = None;
        *self.cache.lock().unwrap() = None;
    }

    /// Keep reading and checking the store, but forget the private key.
    ///
    /// For a long-running process that never changes the store (a relay):
    /// changes then need a new `unlock`. The key is wiped from memory once the
    /// last reference to it is gone. The key that opens store.json (derived
    /// from it, useless for anything else) is kept.
    pub fn drop_private_key(&self) {
        self.unlocked.lock().unwrap().identity = None;
    }

    pub fn has_private_key(&self) -> bool {
        self.unlocked.lock().unwrap().identity.is_some()
    }

    pub fn username(&self) -> Result<String, KeyStoreError> {
        Ok(self.snapshot()?.username.clone())
    }

    /// Your own public key, as recorded in your (verified) store.
    pub fn public_key(&self) -> Result<PublicIdentity, KeyStoreError> {
        Ok(self.snapshot()?.public_key)
    }

    // --- contacts ----------------------------------------------------------------

    pub fn contacts(&self) -> Result<BTreeMap<String, PublicIdentity>, KeyStoreError> {
        Ok(self.snapshot()?.contacts.clone())
    }

    pub fn contact(&self, name: &str) -> Result<Option<PublicIdentity>, KeyStoreError> {
        Ok(self.snapshot()?.contacts.get(name).copied())
    }

    pub fn add_contact(&self, name: &str, key: PublicIdentity) -> Result<(), KeyStoreError> {
        check_name(name, "contact name")?;
        let _lock = self.lock(true)?;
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
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        if state.contacts.remove(name).is_none() {
            return err(format!("no contact named {name:?}"));
        }
        state.inboxes.remove(name);
        state.clients.remove(name);
        for members in state.groups.values_mut() {
            members.retain(|m| m != name);
        }
        state.groups.retain(|_, members| !members.is_empty());
        self.save(state)
    }

    // --- groups ------------------------------------------------------------------

    pub fn groups(&self) -> Result<BTreeMap<String, Vec<String>>, KeyStoreError> {
        Ok(self.snapshot()?.groups.clone())
    }

    pub fn group(&self, name: &str) -> Result<Option<Vec<String>>, KeyStoreError> {
        Ok(self.snapshot()?.groups.get(name).cloned())
    }

    pub fn create_group(&self, name: &str, members: &[String]) -> Result<(), KeyStoreError> {
        check_name(name, "group name")?;
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        if state.groups.contains_key(name) {
            return err(format!("group {name:?} already exists"));
        }
        if name == state.username || state.contacts.contains_key(name) {
            // One name for both: a message meant for one could go to the other.
            return err(format!("{name:?} is a person's name already; give the group another one"));
        }
        let members = verified_members(&state, members)?;
        state.groups.insert(name.to_owned(), members);
        self.save(state)
    }

    pub fn add_group_member(&self, name: &str, member: &str) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true)?;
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
        Ok(self.snapshot()?.relay.clone())
    }

    pub fn set_relay(&self, relay: Option<Relay>) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        state.relay = relay;
        self.save(state)
    }

    // --- relay-free mode ----------------------------------------------------------

    /// Contacts' inboxes, by contact name.
    pub fn inboxes(&self) -> Result<BTreeMap<String, Relay>, KeyStoreError> {
        Ok(self.snapshot()?.inboxes.clone())
    }

    pub fn inbox(&self, name: &str) -> Result<Option<Relay>, KeyStoreError> {
        Ok(self.snapshot()?.inboxes.get(name).cloned())
    }

    /// Save (or with None forget) a contact's inbox: they must be a contact,
    /// and it must be an onion service with its certificate, neither yours nor
    /// another contact's. A new inbox is no word about the key they find yours
    /// with, so that is forgotten: [`set_address`](Self::set_address) saves both.
    pub fn set_inbox(&self, name: &str, inbox: Option<Relay>) -> Result<(), KeyStoreError> {
        self.set_reach(name, inbox, None)
    }

    /// Save what a contact's invite says of reaching each other: their inbox, and the key they
    /// find yours with. (From then on your onion service lets that key find it, and
    /// not the one they had before.)
    pub fn set_address(&self, name: &str, inbox: Relay, client: ClientKey) -> Result<(), KeyStoreError> {
        self.set_reach(name, Some(inbox), Some(client))
    }

    fn set_reach(&self, name: &str, inbox: Option<Relay>, client: Option<ClientKey>) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        if !state.contacts.contains_key(name) {
            return err(format!("no contact named {name:?}"));
        }
        match inbox {
            Some(inbox) => {
                inbox.check_inbox().map_err(KeyStoreError::refused)?;
                if state.direct.as_ref().is_some_and(|own| own.same_inbox(&inbox)) {
                    return err(format!(
                        "the inbox in {name}'s invite code is your own, so it was not saved. Ask {name} for their code again, \
                         and check it with them on a call"
                    ));
                }
                if let Some((other, _)) = state.inboxes.iter().find(|(other, known)| *other != name && known.same_inbox(&inbox)) {
                    return err(format!(
                        "the inbox in {name}'s invite code is the one saved for {other}, so it was not saved: one of the two is wrong. \
                         Check with both on a call. If it is {name}'s, run 'chatty remove-contact {other}', then add {name}'s code again"
                    ));
                }
                state.inboxes.insert(name.to_owned(), inbox);
            }
            None => {
                state.inboxes.remove(name);
            }
        }
        match client {
            Some(client) => {
                check_client_key(&client).map_err(KeyStoreError::refused)?;
                state.clients.insert(name.to_owned(), client);
            }
            None => {
                state.clients.remove(name);
            }
        }
        self.save(state)
    }

    /// Your own inbox, if relay-free mode is on.
    pub fn direct(&self) -> Result<Option<Relay>, KeyStoreError> {
        Ok(self.snapshot()?.direct.clone())
    }

    /// Turn relay-free mode on, with your own inbox, or off. A contact's inbox
    /// that turns out to be yours is forgotten, with a warning.
    pub fn set_direct(&self, inbox: Option<Relay>) -> Result<(), KeyStoreError> {
        if let Some(inbox) = &inbox {
            inbox.check_inbox().map_err(KeyStoreError::refused)?;
        }
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        if let Some(own) = &inbox {
            state.inboxes.retain(|name, known| {
                let yours = known.same_inbox(own);
                if yours {
                    self.warn(format!(
                        "the inbox saved for {name} was your own, so it is forgotten. Ask {name} for their invite code again"
                    ));
                }
                !yours
            });
        }
        state.direct = inbox;
        self.save(state)
    }

    // --- finding each other's inboxes ----------------------------------------------

    /// Your invite code, signed. Makes your key for finding friends' inboxes if you have none yet.
    /// After [`KeyStore::drop_private_key`]: the one made before, for as long as it is right.
    pub fn invite(&self) -> Result<Invite, KeyStoreError> {
        let identity = self.unlocked.lock().unwrap().identity.clone(); // the key you really hold, not what a file claims
        let snapshot = self.snapshot()?;
        let Some(identity) = identity else {
            let made = self.unlocked.lock().unwrap().invite.clone();
            let still = |made: &Invite| made.username == snapshot.username && Some(&made.inbox) == snapshot.direct.as_ref();
            return made.filter(still).ok_or_else(|| KeyStoreError::refused(LOCKED));
        };
        let inbox = snapshot
            .direct
            .clone()
            .ok_or_else(|| KeyStoreError::refused("you have no address to put in an invite code yet: chatty direct on"))?;
        let salt = self.client_salt()?;
        let invite = Invite::new(&snapshot.username, &identity, inbox, self.client_secret(&salt)?.public());
        self.unlocked.lock().unwrap().invite = Some(invite.clone());
        Ok(invite)
    }

    /// Make sure that you have a key for finding friends' inboxes: what it is made from.
    fn client_salt(&self) -> Result<[u8; 32], KeyStoreError> {
        if let Some(salt) = self.snapshot()?.client_salt {
            return Ok(salt);
        }
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        if let Some(salt) = state.client_salt {
            return Ok(salt); // made by another Chatty just now
        }
        let salt = crypto::random_bytes();
        state.client_salt = Some(salt);
        self.save(state)?;
        Ok(salt)
    }

    fn client_secret(&self, salt: &[u8; 32]) -> Result<ClientSecret, KeyStoreError> {
        let store_key = self.unlocked.lock().unwrap().store_key.clone();
        let store_key = store_key.ok_or_else(|| KeyStoreError::refused(LOCKED))?;
        Ok(store_key.with(|store_key| {
            ClientSecret::new(|secret| {
                hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), store_key)
                    .expand(CLIENT_DOMAIN, secret)
                    .expect("32 bytes is a valid HKDF length")
            })
        }))
    }

    /// Who may find your inbox, and whose you can find, as `snapshot` has it.
    pub fn access(&self, snapshot: &Snapshot) -> Result<Access, KeyStoreError> {
        Ok(Access {
            friends: snapshot.clients.values().copied().collect(),
            inboxes: snapshot.inboxes.values().map(|inbox| inbox.host.clone()).collect(),
            secret: snapshot.client_salt.map(|salt| self.client_secret(&salt)).transpose()?.map(Arc::new),
        })
    }

    // --- Tor ---------------------------------------------------------------------

    /// Whether relays are reached only through Tor, and where Tor listens.
    pub fn tor(&self) -> Result<Option<TorSetting>, KeyStoreError> {
        Ok(self.snapshot()?.tor)
    }

    pub fn set_tor(&self, tor: Option<TorSetting>) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        state.tor = tor;
        self.save(state)
    }

    /// The bridges you set, a line each.
    pub fn bridges(&self) -> Result<Option<String>, KeyStoreError> {
        Ok(self.snapshot()?.bridges.clone())
    }

    /// Save the bridges to reach Tor through, a line each (plain ASCII), or with
    /// None forget them. Only their size and characters are checked here.
    pub fn set_bridges(&self, bridges: Option<&str>) -> Result<(), KeyStoreError> {
        if bridges.is_some_and(|text| !plausible_bridges(text)) {
            return err("these are no bridges: give lines of plain text, 32 KB at most");
        }
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        state.bridges = bridges.map(str::to_owned);
        self.save(state)
    }

    // --- watching for spy tools ----------------------------------------------------

    /// Whether Chatty may look at the other programs on this computer for spy tools.
    pub fn watch(&self) -> Result<bool, KeyStoreError> {
        Ok(self.snapshot()?.watch)
    }

    pub fn set_watch(&self, watch: bool) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        state.watch = watch;
        self.save(state)
    }

    /// Whether Chatty may look at this computer's devices (`hardware`).
    pub fn devices(&self) -> Result<bool, KeyStoreError> {
        Ok(self.snapshot()?.devices)
    }

    pub fn set_devices(&self, devices: bool) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        state.devices = devices;
        self.save(state)
    }

    /// Whether Chatty erases your keys once it finds a debugger attached while it is open (`wipe`).
    pub fn erase(&self) -> Result<bool, KeyStoreError> {
        Ok(self.snapshot()?.erase)
    }

    pub fn set_erase(&self, erase: bool) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        state.erase = erase;
        self.save(state)
    }

    // --- what you agreed to ------------------------------------------------------

    pub fn protection(&self) -> Result<Protection, KeyStoreError> {
        Ok(self.snapshot()?.protection)
    }

    /// Change some of it. Nothing is written if it stays as it is.
    pub fn change_protection(&self, change: impl FnOnce(&mut Protection)) -> Result<(), KeyStoreError> {
        let _lock = self.lock(true)?;
        let mut state = self.load_locked()?;
        let before = state.protection;
        change(&mut state.protection);
        if state.protection == before {
            return Ok(());
        }
        self.save(state)
    }

    // --- erasing -----------------------------------------------------------------

    /// The name of the secret that identity.key is tied to. None: it is tied to nothing, or not there.
    pub(crate) fn device_name(&self) -> Result<Option<String>, KeyStoreError> {
        if !is_there(&self.home.join(IDENTITY)) {
            return Ok(None);
        }
        Ok(self.key_file()?.tie().map(|tie| tie.name()))
    }

    /// Forget the secret with this name. False: no keyring is here that could hold it.
    pub(crate) fn forget_device(&self, name: &str) -> Result<bool, KeyStoreError> {
        self.keeper().forget(name)?;
        Ok(self.keeper().available())
    }

    /// Forget what the keyring knows of this home; see [`RollbackAnchor::forget`].
    pub(crate) fn forget_anchor(&self) -> Result<bool, KeyStoreError> {
        self.anchor().forget()
    }

    // --- reading, cached ---------------------------------------------------------

    /// The whole store, verified: one read for a username, key, contacts,
    /// groups and relay that belong together.
    ///
    /// Cheap to call often (for every message received): the verified copy is
    /// kept, and store.json is only read again when its size, time or file id
    /// changed, or a second has passed; its signature is only checked again
    /// when its contents changed, and the rollback anchor (the OS keyring) is
    /// asked at most once a second unless the contents changed. A copy older
    /// than one this process has seen is refused, anchor or not.
    ///
    /// While the store cannot be read ([`Failure::Unavailable`], such as a locked
    /// keyring), that is the last copy this process verified, if it has one, and
    /// a warning says so once: nobody was removed, so a chat goes on. Nothing can
    /// be changed until it can be read again.
    ///
    /// Errors: [`Failure::Refused`] when the store cannot be trusted.
    /// A contact that was removed is simply missing from the snapshot.
    pub fn snapshot(&self) -> Result<Arc<Snapshot>, KeyStoreError> {
        let stamp = file_stamp(&self.home.join(STORE)).ok();
        let known = self.cached();
        if let Some(known) = known.as_ref().filter(|known| stamp.as_ref() == Some(&known.stamp) && known.checked.elapsed() < RECHECK) {
            return Ok(known.snapshot.clone());
        }
        match (self.read_snapshot(known.clone()), known) {
            (Err(e), Some(known)) if e.is_unavailable() => {
                if !self.behind.swap(true, Ordering::SeqCst) {
                    self.warn(format!("your contact list cannot be read just now, so the last one read stays in use: {e}"));
                }
                // As it was before reading: a change made since then is read at once.
                let stamp = stamp.unwrap_or(known.stamp);
                Ok(self.remember(Cached { stamp, checked: std::time::Instant::now() + RETRY, ..known }))
            }
            (read, _) => {
                self.behind.store(false, Ordering::SeqCst);
                read
            }
        }
    }

    fn read_snapshot(&self, before: Option<Cached>) -> Result<Arc<Snapshot>, KeyStoreError> {
        let path = self.home.join(STORE);
        let _lock = self.lock(false)?;
        let stamp = file_stamp(&path).map_err(|e| self.read_error(STORE, e))?;
        let raw = self.read(STORE)?;
        let digest = crypto::sha256(&raw);
        if let Some(cached) = before.filter(|c| c.digest == digest) {
            // The same contents: no need to check the signature again.
            let fresh = cached.checked.elapsed() < RECHECK;
            if !fresh {
                self.check_newest(&cached.snapshot.public_key, cached.snapshot.version, &hex::encode(digest))?;
            }
            let checked = if fresh { cached.checked } else { std::time::Instant::now() };
            return Ok(self.remember(Cached { stamp, checked, ..cached }));
        }
        let (state, digest_hex, _) = self.verify_raw(&raw)?;
        self.check_newest(&state.public_key, state.version, &digest_hex)?;
        Ok(self.remember(Cached { stamp, digest, snapshot: Arc::new(Snapshot::of(&state)), checked: std::time::Instant::now() }))
    }

    fn cached(&self) -> Option<Cached> {
        self.cache.lock().unwrap().clone()
    }

    fn remember(&self, cached: Cached) -> Arc<Snapshot> {
        let snapshot = cached.snapshot.clone();
        *self.cache.lock().unwrap() = Some(cached);
        snapshot
    }

    // --- signed store ------------------------------------------------------------

    /// Hold `store.lock` (shared for reading) until the guard is dropped.
    ///
    /// Changing the store fails if the lock cannot be had: two processes
    /// changing it at once could undo each other's changes. Reading goes on
    /// without the lock if the lock file cannot be opened (a read-only home):
    /// reads only ever see a whole file.
    fn lock(&self, exclusive: bool) -> Result<LockGuard, KeyStoreError> {
        if is_erased(&self.home) {
            return Err(KeyStoreError::unavailable("Chatty is being erased"));
        }
        if !self.home.is_dir() {
            return Ok(LockGuard(None)); // no home yet: reading fails with a clear message anyway
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        no_follow(&mut options);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = match options.open(self.home.join(LOCK)) {
            Ok(file) => file,
            Err(_) if !exclusive => return Ok(LockGuard(None)),
            Err(e) => return Err(KeyStoreError::unavailable(format!("cannot lock {LOCK} in {}: {e}", self.home.display()))),
        };
        let locked = if exclusive { file.lock() } else { file.lock_shared() };
        match locked {
            Ok(()) => Ok(LockGuard(Some(file))),
            Err(_) if !exclusive => Ok(LockGuard(None)),
            Err(e) => Err(KeyStoreError::unavailable(format!("cannot lock {LOCK} in {}: {e}", self.home.display()))),
        }
    }

    fn load(&self) -> Result<State, KeyStoreError> {
        let _lock = self.lock(false)?;
        self.load_locked()
    }

    /// The store, verified and checked against the rollback anchor (always asked).
    fn load_locked(&self) -> Result<State, KeyStoreError> {
        let (state, digest, _) = self.verified()?;
        self.check_newest(&state.public_key, state.version, &digest)?;
        Ok(state)
    }

    /// Refuse a store older than the newest seen, by the anchor or this process.
    fn check_newest(&self, own: &PublicIdentity, version: u64, digest: &str) -> Result<(), KeyStoreError> {
        let anchored = self.anchor().load(own)?;
        if let Some((newest, known)) = &anchored {
            check_not_older(version, digest, *newest, known)?;
        }
        let mut seen = self.newest_seen.lock().unwrap();
        // The anchor vouching for exactly this copy wins: e.g. after 'chatty reanchor' elsewhere.
        let vouched = anchored.as_ref().is_some_and(|(v, d)| *v == version && crypto::constant_time_eq(d.as_bytes(), digest.as_bytes()));
        if let (Some((newest, known)), false) = (seen.as_ref(), vouched) {
            check_not_older(version, digest, *newest, known)?;
        }
        if anchored.as_ref().is_none_or(|(newest, _)| version > *newest) {
            self.anchor().store(own, version, digest)?; // e.g. saved just before a crash
        }
        *seen = Some((version, digest.to_owned()));
        Ok(())
    }

    /// The store, checked against your identity's signature; the file's sha256;
    /// whether it is still in the old, unsealed format.
    fn verified(&self) -> Result<(State, String, bool), KeyStoreError> {
        let raw = self.read(STORE)?;
        self.verify_raw(&raw)
    }

    fn verify_raw(&self, raw: &[u8]) -> Result<(State, String, bool), KeyStoreError> {
        let (own_key, store_key) = {
            let unlocked = self.unlocked.lock().unwrap();
            match (unlocked.own_key, unlocked.store_key.clone()) {
                (Some(own), Some(key)) => (own, key),
                _ => return err(LOCKED),
            }
        };
        let data = json::parse(raw).map_err(|_| KeyStoreError::refused("store.json is corrupt"))?;
        let (document, plain) = match data.get("sealed") {
            Some(_) => (Zeroizing::new(store_key.with(|key| unseal(&data, key))?), false),
            None => (Zeroizing::new(raw.to_vec()), true),
        };
        let state = verify_signed(&document, &own_key)?;
        if !plain && data.get("version") != Some(&Value::Int(state.version as i128)) {
            return err("store.json is corrupt or was modified outside Chatty");
        }
        Ok((state, hex::encode(crypto::sha256(raw)), plain))
    }

    /// Seal a store.json written before stores were sealed (once, at unlock).
    fn seal_if_plain(&self) -> Result<(), KeyStoreError> {
        if !self.has_private_key() {
            return Ok(());
        }
        // Looked at first under the shared lock: an unlock needs no exclusive one (a read-only home).
        let plain = {
            let _lock = self.lock(false)?;
            self.verified()?.2
        };
        if !plain {
            return Ok(());
        }
        let _lock = self.lock(true)?;
        let (state, digest, plain) = self.verified()?;
        if plain {
            self.check_newest(&state.public_key, state.version, &digest)?;
            self.save(state)?;
        }
        Ok(())
    }

    fn save(&self, mut state: State) -> Result<(), KeyStoreError> {
        let (identity, store_key) = {
            let unlocked = self.unlocked.lock().unwrap();
            match (unlocked.identity.clone(), unlocked.store_key.clone()) {
                (Some(identity), Some(key)) => (identity, key),
                _ => return err(LOCKED),
            }
        };
        state.version = state.version.checked_add(1).ok_or_else(|| KeyStoreError::refused("store.json cannot be changed any more"))?;
        let blob = sign_and_seal(&state, &identity, &store_key)?;
        self.write(STORE, blob.as_bytes())?;
        *self.cache.lock().unwrap() = None;
        let digest = hex::encode(crypto::sha256(blob.as_bytes()));
        *self.newest_seen.lock().unwrap() = Some((state.version, digest.clone()));
        let _ = self.write(LAST, blob.as_bytes()); // only a help for later (see `compare`)
                                                   // After the file: a crash in between leaves a newer file, which is accepted.
        self.anchor().store(&state.public_key, state.version, &digest)
    }

    // --- file helpers ------------------------------------------------------------

    /// On Unix: the home must be a folder you own; access for others is
    /// removed, with a warning.
    fn check_home(&self) -> Result<(), KeyStoreError> {
        match check_private_dir(&self.home) {
            Ok(Some(warning)) => self.warn(warning),
            Ok(None) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {} // reading says what to do
            Err(e) => return Err(KeyStoreError::refused(e.to_string())),
        }
        Ok(())
    }

    fn read(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        match read_private(&self.home.join(name)) {
            Ok((data, warning)) => {
                if let Some(warning) = warning {
                    self.warn(warning);
                }
                Ok(data)
            }
            Err(e) => Err(self.read_error(name, e)),
        }
    }

    fn read_error(&self, name: &str, e: std::io::Error) -> KeyStoreError {
        match e.kind() {
            ErrorKind::NotFound => {
                let set_up = self.exists() || (name == IDENTITY && is_there(&self.home.join(STORE)));
                let hint = if set_up { "restore it from a backup" } else { "run 'chatty setup' first" };
                KeyStoreError::refused(format!("{name} is missing from {}; {hint}", self.home.display()))
            }
            // Refusals made by read_private itself: not something that passes.
            ErrorKind::InvalidData | ErrorKind::PermissionDenied => KeyStoreError::refused(format!("cannot read {name}: {e}")),
            _ => KeyStoreError::unavailable(format!("cannot read {name}: {e}")),
        }
    }

    fn write(&self, name: &str, data: &[u8]) -> Result<(), KeyStoreError> {
        if is_erased(&self.home) {
            return Err(KeyStoreError::unavailable("Chatty is being erased"));
        }
        write_private(&self.home.join(name), data).map_err(|e| KeyStoreError::unavailable(format!("cannot write {name}: {e}")))
    }
}

/// Refuse `(version, digest)` if older than `(newest, known)`, saying why.
fn check_not_older(version: u64, digest: &str, newest: u64, known: &str) -> Result<(), KeyStoreError> {
    if newest.checked_sub(1) == Some(version) {
        return err(format!(
            "store.json is one change behind (version {version}, but version {newest} was saved). Most likely \
             your last change was lost, e.g. in a power cut: run 'chatty reanchor' to accept this copy, then \
             redo that change. If you made no change just before, someone may have put back an older copy."
        ));
    }
    if version < newest {
        return err(format!(
            "store.json has been rolled back to an older copy (version {version}, but version {newest} \
             was seen before). It may bring back contacts you removed. If you restored it from a \
             backup on purpose, run 'chatty reanchor'."
        ));
    }
    if version == newest && !crypto::constant_time_eq(digest.as_bytes(), known.as_bytes()) {
        return err(format!(
            "store.json was replaced by a different copy of version {newest}. If you restored it \
             from a backup on purpose, run 'chatty reanchor'."
        ));
    }
    Ok(())
}

// --- what an older store changes ---------------------------------------------------------

/// What `chatty reanchor` would make of the store.json on disk. Its text is for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The newest store was still there to compare with: `lines` are the
    /// differences. Else they are what the file holds.
    pub compared: bool,
    pub lines: Vec<String>,
}

impl fmt::Display for Restored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.compared, self.lines.is_empty()) {
            (true, true) => return f.write_str("this store.json has the same contacts, groups and settings as the newest one found here"),
            (true, false) => f.write_str("compared with the newest contact list found here, this store.json changes:")?,
            (false, _) => f.write_str("your newest contact list is gone, so nothing can be compared. This store.json holds:")?,
        }
        self.lines.iter().try_for_each(|line| write!(f, "\n  {line}"))
    }
}

fn relay_text(relay: &Relay) -> String {
    match relay.fingerprint {
        Some(fingerprint) => format!("{relay} (certificate {})", hex::encode(fingerprint)),
        None => relay.to_string(),
    }
}

/// Every setting of the store, by name, in words.
fn settings(store: &Snapshot) -> [(&'static str, String); 15] {
    let or_none = |relay: &Option<Relay>| relay.as_ref().map_or("none".to_owned(), relay_text);
    let on = |on: bool| if on { "on" } else { "off" }.to_owned();
    let minutes = |minutes: u32| if minutes == 0 { "never".to_owned() } else { minutes.to_string() };
    [
        ("your name", store.username.clone()),
        ("your relay", or_none(&store.relay)),
        ("reaching relays only through Tor", store.tor.map_or("off".into(), |tor| format!("on ({})", tor.socks))),
        ("your address on Tor", store.direct.as_ref().map_or("none".into(), relay_text)),
        ("your bridges", store.bridges.as_ref().map_or("none".into(), |lines| lines.trim_end().replace('\n', "; "))),
        ("your key for finding friends", store.client_salt.map_or("none".into(), |salt| format!("number {}", hex::encode(&salt[..4])))),
        ("looking for spy tools", on(store.watch)),
        ("looking at devices", on(store.devices)),
        ("erasing your keys when a debugger is found", on(store.erase)),
        (
            "your answer to turning on protection",
            match store.protection.agreed {
                None => "none".into(),
                Some(yes) => if yes { "yes" } else { "no" }.into(),
            },
        ),
        ("covering your chats behind another window", on(store.protection.cover)),
        ("locking behind another window", on(store.protection.lock_away)),
        ("locking after minutes away", minutes(store.protection.lock_after)),
        ("forgetting what you read after minutes", minutes(store.protection.clear_after)),
        (
            "seen on this computer before",
            match (store.protection.own_tor, store.protection.keyring) {
                (true, true) => "Chatty's own Tor and a keyring",
                (true, false) => "Chatty's own Tor",
                (false, true) => "a keyring",
                (false, false) => "nothing",
            }
            .into(),
        ),
    ]
}

/// What is different in `new`, a line each: people first.
fn changes(old: &Snapshot, new: &Snapshot) -> Vec<String> {
    let mut lines = Vec::new();
    for (name, key) in &new.contacts {
        match old.contacts.get(name) {
            None => lines.push(format!("{name} is a contact again (safety number {})", key.fingerprint())),
            Some(newest) if newest != key => {
                lines.push(format!("{name} has another key: safety number {}, not {}", key.fingerprint(), newest.fingerprint()))
            }
            Some(_) => {}
        }
    }
    let gone = |name: &&String| !new.contacts.contains_key(*name);
    lines.extend(old.contacts.keys().filter(gone).map(|name| format!("{name} is no longer a contact")));
    // of someone who comes or goes, the line above is enough
    for name in new.contacts.keys().filter(|name| old.contacts.contains_key(*name)) {
        match (old.inboxes.get(name), new.inboxes.get(name)) {
            (before, after) if before == after => {}
            (_, Some(after)) => lines.push(format!("{name}'s inbox is {}", relay_text(after))),
            (_, None) => lines.push(format!("{name}'s inbox is not known")),
        }
        match (old.clients.get(name), new.clients.get(name)) {
            (before, after) if before == after => {}
            (_, Some(_)) => lines.push(format!("{name} finds your inbox with another key")),
            (_, None) => lines.push(format!("{name} can no longer find your inbox")),
        }
    }
    for (name, members) in &new.groups {
        if old.groups.get(name) != Some(members) {
            let what = if old.groups.contains_key(name) { "has other members" } else { "is there again" };
            lines.push(format!("group {name} {what}: {}", members.join(", ")));
        }
    }
    let gone = |name: &&String| !new.groups.contains_key(*name);
    lines.extend(old.groups.keys().filter(gone).map(|name| format!("group {name} is gone")));
    for ((what, before), (_, after)) in settings(old).into_iter().zip(settings(new)) {
        if before != after {
            lines.push(format!("{what}: {after} (it was: {before})"));
        }
    }
    lines
}

/// Everything in `store`, a line each.
fn contents(store: &Snapshot) -> Vec<String> {
    let mut lines: Vec<String> =
        store.contacts.iter().map(|(name, key)| format!("contact {name} (safety number {})", key.fingerprint())).collect();
    if lines.is_empty() {
        lines.push("no contacts".into());
    }
    lines.extend(store.inboxes.iter().map(|(name, inbox)| format!("{name}'s inbox: {}", relay_text(inbox))));
    let blind: Vec<&str> = store.contacts.keys().filter(|name| !store.clients.contains_key(*name)).map(String::as_str).collect();
    if !blind.is_empty() {
        lines.push(format!("cannot find your inbox: {}", blind.join(", ")));
    }
    lines.extend(store.groups.iter().map(|(name, members)| format!("group {name}: {}", members.join(", "))));
    lines.extend(settings(store).into_iter().map(|(what, is)| format!("{what}: {is}")));
    lines
}

/// A signed store document (the format of store.json before sealing), checked
/// against your own key.
fn verify_signed(raw: &[u8], own_key: &PublicIdentity) -> Result<State, KeyStoreError> {
    let data = json::parse(raw).map_err(|_| KeyStoreError::refused("store.json is corrupt"))?;
    let members = data.as_object().ok_or_else(|| KeyStoreError::refused("store.json is corrupt"))?;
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
    State::parse(&payload)
}

// --- sealing ------------------------------------------------------------------------------

/// The key that seals store.json: derived from your identity, so only you can
/// open the file (it holds your whole circle of friends).
///
/// Ed25519 signatures are deterministic (RFC 8032), and this message is never
/// signed for anything else, so the signature is a secret only the identity
/// can make, the same every time: HKDF turns it into the key. (crypto.rs does
/// not give out the private key itself.)
fn store_key(identity: &Identity) -> Locked<32> {
    let secret = Zeroizing::new(identity.sign(STORE_KEY_MESSAGE));
    Locked::new(|key| {
        hkdf::Hkdf::<sha2::Sha256>::new(None, secret.as_ref()).expand(SEAL_DOMAIN, key).expect("32 bytes is a valid HKDF length")
    })
}

/// store.json for `state`, as written.
fn sign_and_seal(state: &State, identity: &Identity, store_key: &Locked<32>) -> Result<String, KeyStoreError> {
    let payload = state.payload();
    let signature = identity.sign(&signed_bytes(&payload)?);
    let Value::Object(mut members) = payload else { unreachable!() };
    members.push(("signature".into(), Value::str(hex::encode(signature))));
    let document = Zeroizing::new(json::dumps_pretty(&Value::Object(members)).map_err(|e| KeyStoreError::refused(e.0))?);
    store_key.with(|key| seal(document.as_bytes(), state.version, key))
}

const SEAL_DOMAIN: &[u8] = b"chatty/store-enc/v1";
/// Makes your key for finding friends' inboxes out of the store's key and a random salt.
const CLIENT_DOMAIN: &[u8] = b"chatty/tor-client/v1";
const STORE_KEY_MESSAGE: &[u8] = b"chatty/store-enc/v1: derive the key that seals store.json";

fn seal_aad(version: u64) -> Vec<u8> {
    [SEAL_DOMAIN, &version.to_be_bytes()].concat()
}

/// store.json as written: `{"sealed": base64(nonce ‖ ciphertext), "version": n}`,
/// the signed document inside sealed with XChaCha20-Poly1305 under `key`.
fn seal(document: &[u8], version: u64, key: &[u8; 32]) -> Result<String, KeyStoreError> {
    use base64::Engine;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let nonce: [u8; 24] = crypto::random_bytes();
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    let aad = seal_aad(version);
    let sealed = cipher
        .encrypt((&nonce).into(), Payload { msg: document, aad: &aad })
        .map_err(|_| KeyStoreError::refused("cannot seal store.json"))?;
    let blob = [nonce.as_slice(), &sealed].concat();
    let file =
        Value::object([("sealed", Value::str(base64::engine::general_purpose::STANDARD.encode(blob))), ("version", Value::int(version))]);
    json::dumps_pretty(&file).map_err(|e| KeyStoreError::refused(e.0))
}

fn unseal(data: &Value, key: &[u8; 32]) -> Result<Vec<u8>, KeyStoreError> {
    use base64::Engine;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let corrupt = || KeyStoreError::refused("store.json is corrupt or was modified outside Chatty");
    let members = data.as_object().ok_or_else(corrupt)?;
    if members.len() != 2 || !members.iter().all(|(k, _)| k == "sealed" || k == "version") {
        return Err(corrupt());
    }
    let version = match data.get("version") {
        Some(Value::Int(v)) if *v >= 0 && *v <= u64::MAX as i128 => *v as u64,
        _ => return Err(corrupt()),
    };
    let text = data.get("sealed").and_then(Value::as_str).ok_or_else(corrupt)?;
    let blob = base64::engine::general_purpose::STANDARD.decode(text).map_err(|_| corrupt())?;
    let (nonce, sealed) = blob.split_first_chunk::<24>().ok_or_else(corrupt)?;
    if sealed.len() < crypto::TAG_SIZE {
        return Err(corrupt());
    }
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    cipher.decrypt(nonce.into(), Payload { msg: sealed, aad: &seal_aad(version) }).map_err(|_| {
        KeyStoreError::refused(
            "store.json is not signed by your identity (it does not open with your key): \
             it has been replaced or modified outside Chatty",
        )
    })
}

// --- files -------------------------------------------------------------------------------

/// Whether anything has this name, a link that leads nowhere included. Yes if
/// that cannot be told: the caller would write there.
pub(crate) fn is_there(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == ErrorKind::NotFound)
}

/// What identifies a version of a file without reading it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    /// Unix: device, inode, and the inode's change time; elsewhere: when it was created.
    id: (u64, u64, i64, i64),
    created: Option<std::time::SystemTime>,
}

fn file_stamp(path: &Path) -> std::io::Result<FileStamp> {
    let info = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        (info.dev(), info.ino(), info.ctime(), info.ctime_nsec())
    };
    #[cfg(not(unix))]
    let id = (0, 0, 0, 0);
    Ok(FileStamp { len: info.len(), modified: info.modified().ok(), id, created: info.created().ok() })
}

/// Open for reading without following a symlink at the last step (Unix
/// O_NOFOLLOW, Windows: the link itself is opened, and then refused).
pub(crate) fn no_follow(options: &mut OpenOptions) {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(options, libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(options, 0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    let _ = options;
}

/// Read one of the home's private files: never through a symlink, only a
/// regular file you own. Unix: if others may read or write it, it is made
/// private (0600) and a warning returned.
pub(crate) fn read_private(path: &Path) -> std::io::Result<(Vec<u8>, Option<String>)> {
    let refused = |why: String| std::io::Error::new(ErrorKind::InvalidData, why);
    let mut options = OpenOptions::new();
    options.read(true);
    no_follow(&mut options);
    let mut file = match options.open(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(refused("it is a symbolic link; refusing to follow it".into())),
        Err(e) => return Err(e),
    };
    let info = file.metadata()?;
    if info.file_type().is_symlink() {
        return Err(refused("it is a symbolic link; refusing to follow it".into()));
    }
    if !info.is_file() {
        return Err(refused("it is not a regular file".into()));
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut warning = None;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if info.uid() != crate::hardening::euid() {
            return Err(refused(format!("it belongs to another user (uid {}); refusing to trust it", info.uid())));
        }
        let mode = info.mode() & 0o777;
        if mode & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            warning = Some(exposed_warning(path, mode));
        }
    }
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut data)?;
    Ok((data, warning))
}

/// Read a file that any program of yours can have put there: only a regular one, with at most `most` bytes.
pub(crate) fn read_at_most(path: &Path, most: usize) -> std::io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    no_follow(&mut options);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, most as u64 + 1), &mut data)?;
    if data.len() > most {
        return Err(ErrorKind::FileTooLarge.into());
    }
    Ok(data)
}

#[cfg(unix)]
fn exposed_warning(path: &Path, mode: u32) -> String {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let risk = if name == IDENTITY {
        "Someone with a copy of your sealed key can try to guess your passphrase offline; if others \
         use this computer and your passphrase is weak, make a new identity."
    } else {
        "Others may have read it."
    };
    format!("{} could be read or changed by other users (mode {mode:03o}); it is private now (600). {risk}", path.display())
}

/// Unix: `path` must be a folder you own. If others had any access, it is
/// taken away (0700) and a warning returned. Windows: a warning if its access
/// list lets in other accounts (nothing is changed).
fn check_private_dir(path: &Path) -> std::io::Result<Option<String>> {
    let info = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = info.uid();
        // A symlink you own to a folder (a home moved to another disk) is followed.
        let info = if info.file_type().is_symlink() && owner == crate::hardening::euid() { fs::metadata(path)? } else { info };
        let refuse = |why: String| Err(std::io::Error::new(ErrorKind::PermissionDenied, format!("{}: {why}", path.display())));
        if !info.is_dir() {
            return refuse("not a folder".into());
        }
        if owner != crate::hardening::euid() || info.uid() != crate::hardening::euid() {
            return refuse(format!("it belongs to another user (uid {}); refusing to use it", info.uid()));
        }
        let mode = info.mode() & 0o777;
        if mode & 0o077 != 0 {
            close_dir(path)?;
            let writable = if mode & 0o022 != 0 { " Others could have replaced files in it." } else { "" };
            return Ok(Some(format!("{} was open to other users (mode {mode:03o}); it is private now (700).{writable}", path.display())));
        }
    }
    #[cfg(windows)]
    if acl::open_to_others(path) == Some(true) {
        return Ok(Some(format!(
            "{} can be opened by other accounts on this computer: its access list allows more than you, SYSTEM \
             and Administrators. Keep it in your user profile, or remove the other entries (Properties, Security).",
            path.display()
        )));
    }
    let _ = info;
    Ok(None)
}

/// Windows: whether a folder's access list lets in more than you, SYSTEM and
/// the Administrators (read only: nothing is changed). Files in the folder
/// inherit its list, so this covers identity.key and store.json too.
#[cfg(windows)]
#[allow(unsafe_code)]
mod acl {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, GetAce, IsWellKnownSid, WinBuiltinAdministratorsSid, WinCreatorOwnerSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE,
        ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use crate::winapi::User;

    /// `ACCESS_ALLOWED_ACE_TYPE` (in SystemServices, a feature not otherwise needed).
    const ACCESS_ALLOWED: u8 = 0;
    /// The other "allow" kinds: compound, object, callback, callback object.
    const OTHER_ALLOWED: [u8; 4] = [4, 5, 9, 11];

    /// True if an entry of `path`'s access list allows someone else in.
    /// None if the list cannot be read (then nothing is said).
    pub fn open_to_others(path: &Path) -> Option<bool> {
        // SAFETY: a pseudo-handle for this process, which needs no closing.
        let user = User::of(unsafe { GetCurrentProcess() })?;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; the out pointers are valid; owner,
        // group and SACL are not asked for (null). `descriptor` is freed below.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return None;
        }
        // A null list means "everyone may do everything".
        let others = dacl.is_null() || dacl_lets_in_others(dacl, user.sid());
        // SAFETY: `descriptor` was allocated by GetNamedSecurityInfoW for us to free; `dacl` points into it.
        unsafe { LocalFree(descriptor as _) };
        Some(others)
    }

    fn dacl_lets_in_others(dacl: *mut ACL, user: PSID) -> bool {
        // SAFETY: `dacl` is a valid ACL from GetNamedSecurityInfoW, alive until its descriptor is freed.
        let count = unsafe { (*dacl).AceCount };
        for index in 0..u32::from(count) {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: index < AceCount; `ace` receives a pointer into the ACL.
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return true; // unreadable: assume the worst
            }
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { *(ace as *const ACE_HEADER) };
            if OTHER_ALLOWED.contains(&header.AceType) {
                return true;
            }
            if header.AceType != ACCESS_ALLOWED {
                continue; // deny and audit entries let no one in
            }
            // SAFETY: an ACCESS_ALLOWED_ACE: its SID starts at SidStart, within AceSize.
            let sid = unsafe { &(*(ace as *const ACCESS_ALLOWED_ACE)).SidStart as *const u32 as PSID };
            // SAFETY: `sid` and `user` are valid SIDs.
            let known = |kind| unsafe { IsWellKnownSid(sid, kind) } != 0;
            // SAFETY: as above.
            let is_user = unsafe { EqualSid(sid, user) } != 0;
            let inherit_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0;
            if !(is_user || known(WinLocalSystemSid) || known(WinBuiltinAdministratorsSid) || (inherit_only && known(WinCreatorOwnerSid))) {
                return true;
            }
        }
        false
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

/// The homes that this Chatty is erasing from itself, while the rest of it still runs.
static ERASING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// From now on nothing in this process makes files in `home`, but the erase of it: a chat that
/// looks at its store or starts its Tor again meanwhile would bring some of them back.
pub(crate) fn erasing(home: &Path) {
    ERASING.lock().unwrap_or_else(|e| e.into_inner()).push(home.to_owned());
}

pub(crate) fn is_erased(path: &Path) -> bool {
    ERASING.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|home| path.starts_with(home))
}

/// Make `path` (and its parents) a directory, then make it readable only by you.
pub fn make_private_dir(path: &Path) -> std::io::Result<()> {
    if is_erased(path) {
        return Err(std::io::Error::other("Chatty is being erased"));
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)?;
    #[cfg(unix)]
    close_dir(path)?;
    Ok(())
}

/// Close the folder `path` to other users. It is opened for that: a sandbox can tell then whether Chatty may
/// (see `sandbox`), which it can't for a path alone.
#[cfg(unix)]
fn close_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if fs::metadata(path)?.permissions().mode() & 0o7777 != 0o700 {
        fs::File::open(path)?.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// A new temporary file next to `target`, readable by you only, holding `data`, synced.
fn write_temp(target: &Path, data: &[u8]) -> std::io::Result<PathBuf> {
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
    Ok(tmp)
}

/// Write atomically, readable by the owner only: a new temporary file, synced,
/// then renamed over `target`, and the rename itself made durable (the folder
/// synced on Unix; a write-through move on Windows), so a power cut leaves
/// either the old file or the new one, and not the old one after the new was reported.
pub fn write_private(target: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = write_temp(target, data)?;
    durable::replace(&tmp, target)?;
    sync_parent(target)
}

/// As [`write_private`], but fails (AlreadyExists) rather than replace a file
/// that is there, a symlink included.
fn write_private_new(target: &Path, data: &[u8]) -> std::io::Result<()> {
    if fs::symlink_metadata(target).is_ok() {
        return Err(ErrorKind::AlreadyExists.into());
    }
    let tmp = write_temp(target, data)?;
    // A hard link fails if the name is taken, atomically; some file systems have none.
    let linked = fs::hard_link(&tmp, target);
    match linked {
        Ok(()) => fs::remove_file(&tmp)?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        // Without hard links: the caller holds the store's lock, and the name was free above.
        Err(_) => durable::replace(&tmp, target)?,
    }
    sync_parent(target)
}

/// What became of the bytes of a file that another took the place of.
#[derive(Debug, PartialEq, Eq)]
enum Overwritten {
    Yes,
    /// It has a name that is not Chatty's: what is there is not Chatty's to destroy.
    OtherName,
    No(String),
}

/// As [`write_private`], and then overwrite the file that was at `target`, so that it isn't left on the disk (as far as
/// the disk goes along with that). The caller holds the lock.
///
/// A second name, `old`, keeps hold of it meanwhile. So `target` is always a whole file, the one or the other, and what a
/// power cut leaves at `old` is found again. An error: the old file is still in its place. `step` comes before each
/// change to the disk.
fn replace_and_overwrite(
    target: &Path,
    old: &Path,
    data: &[u8],
    step: &mut dyn FnMut() -> std::io::Result<()>,
) -> std::io::Result<Overwritten> {
    let _ = overwrite_and_remove(old, step); // (one left by a power cut: what can't go stays, and there is no second name)
    if names_of(&File::open(target)?)? > 1 {
        step()?;
        write_private(target, data)?;
        return Ok(Overwritten::OtherName);
    }
    step()?;
    if let Err(why) = fs::hard_link(target, old).and_then(|()| sync_parent(old)) {
        // Some file systems have no second names. Unix keeps a file that is open, too, but a power cut would lose it.
        let mut options = OpenOptions::new();
        options.write(true);
        no_follow(&mut options);
        let held = if cfg!(unix) { options.open(target) } else { Err(why) };
        step()?;
        write_private(target, data)?;
        return Ok(held.and_then(crate::wipe::overwrite_open).map_or_else(|e| Overwritten::No(e.to_string()), |()| Overwritten::Yes));
    }
    step()?;
    write_private(target, data)?;
    Ok(overwrite_and_remove(old, step).map_or_else(|e| Overwritten::No(e.to_string()), |()| Overwritten::Yes))
}

/// Overwrite what is at `old`, if this is its only name, and remove that name. Where it has another one, that is the
/// key file in use: a power cut came before the new one took its place.
fn overwrite_and_remove(old: &Path, step: &mut dyn FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    if !is_there(old) {
        return Ok(());
    }
    if fs::symlink_metadata(old)?.is_file() && names_of(&File::open(old)?)? == 1 {
        step()?;
        crate::wipe::overwrite(old)?;
    }
    step()?;
    fs::remove_file(old)?;
    sync_parent(old)
}

/// How many names an open file has.
#[cfg(unix)]
fn names_of(file: &File) -> std::io::Result<u64> {
    file.metadata().map(|about| std::os::unix::fs::MetadataExt::nlink(&about))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn names_of(file: &File) -> std::io::Result<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    let mut about = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: a handle that is open for as long as `file` is borrowed, and a structure of ours that the call fills in.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut about) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(about.nNumberOfLinks.into())
}

/// Make a rename in `target`'s folder durable (Unix); Windows' move already is.
pub(crate) fn sync_parent(target: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()?;
    }
    let _ = target;
    Ok(())
}

/// Renaming a file over another, durably.
mod durable {
    use std::path::Path;

    #[cfg(not(windows))]
    pub fn replace(from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::rename(from, to)
    }

    /// MoveFileExW with MOVEFILE_WRITE_THROUGH: returns only once the move is on disk.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub fn replace(from: &Path, to: &Path) -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
        let wide = |p: &Path| p.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let (from, to) = (wide(from), wide(to));
        // SAFETY: both are NUL-terminated UTF-16 strings that live until the call returns.
        let moved = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
        if moved == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::SCRYPT_LOG_N_MIN;
    use crate::vault::MemoryKeeper;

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

    #[test]
    fn a_passphrase_saved_with_characters_missing_is_saved_in_full() {
        let (_d, anchor, store) = setup();
        let whole = b"secret@passphrase";
        assert!(store.reseal(b"another", whole).is_err());
        reopen(&store, &anchor); // nothing changed
        store.reseal(b"secret passphrase", whole).unwrap();
        assert!(store.take_warnings()[0].contains("AltGr"));
        let fresh = store_at(&store.home, &anchor);
        assert!(fresh.unlock(b"secret passphrase").is_err());
        assert_eq!(fresh.unlock(whole).unwrap().public().raw(), store.snapshot().unwrap().public_key.raw());
    }

    fn sealing_key(store: &KeyStore) -> Zeroizing<[u8; 32]> {
        store.unlocked.lock().unwrap().store_key.as_ref().unwrap().with(|key| Zeroizing::new(*key))
    }

    /// The signed document inside store.json, and the version outside.
    fn inner(store: &KeyStore) -> (Vec<(String, Value)>, u64) {
        let outer = json::parse(&fs::read(store.home.join(STORE)).unwrap()).unwrap();
        let Some(Value::Int(version)) = outer.get("version") else { panic!() };
        let Value::Object(members) = json::parse(&unseal(&outer, &sealing_key(store)).unwrap()).unwrap() else { panic!() };
        (members, *version as u64)
    }

    /// Swap `name`'s key in store.json behind the store's back, as someone who
    /// could open the file but not sign it (for tests elsewhere).
    pub fn swap_contact_key(store: &KeyStore, name: &str, key: PublicIdentity) {
        edit_store(store, |members| {
            for (field, value) in members.iter_mut() {
                if let (true, Value::Object(contacts)) = (field == "contacts", value) {
                    contacts.iter_mut().filter(|(n, _)| n == name).for_each(|(_, k)| *k = Value::str(key.hex()));
                }
            }
        });
    }

    /// Change the signed document inside store.json (as someone who could open it but not sign).
    fn edit_store(store: &KeyStore, f: impl FnOnce(&mut Vec<(String, Value)>)) {
        let (mut members, version) = inner(store);
        f(&mut members);
        let document = json::dumps_pretty(&Value::Object(members)).unwrap();
        fs::write(store.home.join(STORE), seal(document.as_bytes(), version, &sealing_key(store)).unwrap()).unwrap();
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
        for person in ["bob", "alice"] {
            assert!(store.create_group(person, &["carol".into()]).unwrap_err().0.contains("a person's name"));
        }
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
        assert_eq!(anchor.load(&key()).unwrap().unwrap().0, 2);
        fresh.add_contact("carol", key()).unwrap();
        assert_eq!(anchor.load(&key()).unwrap().unwrap().0, 3);
        assert_eq!(store.contacts().unwrap().len(), 2); // changes made elsewhere are seen
    }

    #[test]
    fn without_an_anchor_only_this_process_remembers_the_newest_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::with_anchor(dir.path(), Box::new(NullAnchor)).with_kdf_cost(SCRYPT_LOG_N_MIN);
        assert!(!store.rollback_protected());
        store.create("alice", b"pw").unwrap();
        let old = fs::read(dir.path().join(STORE)).unwrap();
        store.add_contact("bob", key()).unwrap();
        fs::write(dir.path().join(STORE), old).unwrap();
        // This process saw the newer copy: the old one is refused.
        assert!(store.contacts().unwrap_err().0.contains("one change behind"));
        // A new process has nothing to compare with: every signed store is accepted.
        let fresh = KeyStore::with_anchor(dir.path(), Box::new(NullAnchor));
        fresh.unlock(b"pw").unwrap();
        assert!(fresh.contacts().unwrap().is_empty());
    }

    /// A keyring in memory, shared by clones.
    #[derive(Clone, Default)]
    struct FakeKeyring(Arc<Mutex<BTreeMap<String, String>>>);

    impl Keyring for FakeKeyring {
        fn get(&self, name: &str) -> keyring::Result<Option<String>> {
            Ok(self.0.lock().unwrap().get(name).cloned())
        }
        fn set(&self, name: &str, value: &str) -> keyring::Result<()> {
            self.0.lock().unwrap().insert(name.to_owned(), value.to_owned());
            Ok(())
        }
        fn remove(&self, name: &str) -> keyring::Result<()> {
            self.0.lock().unwrap().remove(name);
            Ok(())
        }
    }

    impl FakeKeyring {
        /// The store in `home`, as Chatty opens it with this keyring.
        fn store_at(&self, home: &Path) -> KeyStore {
            let anchor = KeyringAnchor { path: anchor_name(home), before: name_before(home), keyring: Box::new(self.clone()) };
            KeyStore::with_anchor(home, Box::new(anchor)).with_kdf_cost(SCRYPT_LOG_N_MIN)
        }
    }

    #[test]
    fn an_old_store_is_refused_under_another_path_too() {
        let dir = tempfile::tempdir().unwrap();
        let (home, moved) = (dir.path().join("home"), dir.path().join("moved"));
        let keyring = FakeKeyring::default();
        let store = keyring.store_at(&home);
        store.create("alice", b"pw").unwrap();
        store.add_contact("bob", key()).unwrap();
        let old = fs::read(home.join(STORE)).unwrap();
        store.remove_contact("bob").unwrap();
        store.add_contact("carol", key()).unwrap();
        // The folder goes somewhere else: fine, and still protected there.
        fs::rename(&home, &moved).unwrap();
        keyring.store_at(&moved).unlock(b"pw").unwrap();
        fs::write(moved.join(STORE), &old).unwrap();
        assert!(keyring.store_at(&moved).unlock(b"pw").unwrap_err().0.contains("rolled back"));
        let elsewhere = dir.path().join("elsewhere"); // a name the keyring has never seen
        fs::rename(&moved, &elsewhere).unwrap();
        let store = keyring.store_at(&elsewhere);
        assert!(store.unlock(b"pw").unwrap_err().0.contains("rolled back"));
        store.reanchor(b"pw").unwrap(); // on purpose
        keyring.store_at(&elsewhere).unlock(b"pw").unwrap();
        // Another identity's store is not measured against this one's.
        keyring.store_at(&dir.path().join("other")).create("dave", b"pw").unwrap();
    }

    #[test]
    fn the_keyring_forgets_an_identity_without_its_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = FakeKeyring::default();
        let (home, other) = (dir.path().join("home"), dir.path().join("other"));
        fs::create_dir(&home).unwrap();
        fs::create_dir(&other).unwrap();
        keyring.store_at(&other).create("dave", b"pw").unwrap();
        let others = keyring.0.lock().unwrap().clone();
        let own = *keyring.store_at(&home).create("alice", b"pw").unwrap().public();
        assert!(keyring.0.lock().unwrap().contains_key(&identity_name(&own)));
        // Also if it was cut short after any of its entries.
        let all = keyring.0.lock().unwrap().clone();
        for gone in [vec![], vec![identity_name(&own)], vec![identity_name(&own), anchor_name(&home)]] {
            *keyring.0.lock().unwrap() = all.clone();
            gone.iter().for_each(|name| drop(keyring.0.lock().unwrap().remove(name)));
            assert!(keyring.store_at(&home).forget_anchor().unwrap());
            assert_eq!(*keyring.0.lock().unwrap(), others, "and nobody else's entries go");
        }
        assert!(keyring.store_at(&home).forget_anchor().unwrap(), "there is nothing left");
        // An earlier version did not write down whose it is: then it says that something stays.
        *keyring.0.lock().unwrap() = all;
        keyring.0.lock().unwrap().remove(&owner_name(&anchor_name(&home)));
        assert!(!keyring.store_at(&home).forget_anchor().unwrap());
    }

    /// A profile that was set up in the default one's home (alice's), then moved out of it. Its first store.json, and
    /// what the keyring holds since before the move.
    fn moved_profile(keyring: &FakeKeyring, dir: &Path) -> (PathBuf, PublicIdentity, Vec<u8>) {
        let (home, before) = (dir.join("home"), dir.join("home/profiles/work"));
        fs::create_dir_all(&before).unwrap();
        keyring.store_at(&home).create("alice", b"pw").unwrap();
        let store = keyring.store_at(&before);
        let own = *store.create("mallard", b"pw").unwrap().public();
        let old = fs::read(before.join(STORE)).unwrap();
        store.add_contact("bob", key()).unwrap();
        store.add_contact("dave", key()).unwrap();
        assert_eq!(crate::profiles::move_beside(&home).len(), 1);
        let moved = dir.join("home-profiles/work");
        assert!(moved.join(STORE).exists() && !before.exists());
        (moved, own, old)
    }

    #[test]
    fn a_moved_profile_is_guarded_as_before_whatever_the_keyring_knew_of_it() {
        // By its identity too, or only by its path, as earlier versions wrote it, with and without whose it is.
        for (by_identity, owner) in [(true, true), (false, true), (false, false)] {
            let (dir, keyring) = (tempfile::tempdir().unwrap(), FakeKeyring::default());
            let (moved, own, old) = moved_profile(&keyring, dir.path());
            let name = name_before(&moved).unwrap().0;
            let entries = || keyring.0.lock().unwrap();
            assert!(entries().contains_key(&name), "{name}");
            if !by_identity {
                entries().remove(&identity_name(&own));
            }
            if !owner {
                entries().remove(&owner_name(&name));
            }
            let new = fs::read(moved.join(STORE)).unwrap();
            fs::write(moved.join(STORE), &old).unwrap();
            let refused = keyring.store_at(&moved).unlock(b"pw").map(drop);
            assert!(refused.as_ref().is_err_and(|e| e.0.contains("rolled back")), "{by_identity} {owner} {refused:?}");
            fs::write(moved.join(STORE), &new).unwrap();
            let store = keyring.store_at(&moved);
            store.unlock(b"pw").unwrap();
            // The names from before go once there are new ones.
            store.add_contact("carol", key()).unwrap();
            assert!(!entries().keys().any(|name| name.contains("profiles") && !name.contains("home-profiles")));
            assert!(entries().contains_key(&anchor_name(&moved)));
            keyring.store_at(&moved).unlock(b"pw").unwrap();
            fs::write(moved.join(STORE), &new).unwrap();
            assert!(keyring.store_at(&moved).unlock(b"pw").is_err());
        }
    }

    #[test]
    fn what_the_keyring_knows_of_another_home_in_the_old_place_stays_with_that() {
        let (dir, keyring) = (tempfile::tempdir().unwrap(), FakeKeyring::default());
        let (moved, ..) = moved_profile(&keyring, dir.path());
        // An earlier version makes one of the same name there, and has saved more often.
        keyring.store_at(&moved).forget_anchor().unwrap();
        let before = dir.path().join("home/profiles/work");
        fs::create_dir_all(&before).unwrap();
        let other = keyring.store_at(&before);
        other.create("heron", b"pw").unwrap();
        for name in ["bob", "carol", "dave"] {
            other.add_contact(name, key()).unwrap();
        }
        let theirs = keyring.0.lock().unwrap().clone();
        let store = keyring.store_at(&moved);
        store.unlock(b"pw").unwrap();
        store.add_contact("carol", key()).unwrap();
        assert!(theirs.iter().all(|(name, value)| keyring.0.lock().unwrap().get(name) == Some(value)));
        assert!(keyring.store_at(&moved).forget_anchor().unwrap());
        assert_eq!(*keyring.0.lock().unwrap(), theirs);
    }

    #[test]
    fn an_erase_after_a_move_leaves_nothing_in_the_keyring() {
        let (dir, keyring) = (tempfile::tempdir().unwrap(), FakeKeyring::default());
        let (moved, own, _) = moved_profile(&keyring, dir.path());
        let all = keyring.0.lock().unwrap().clone();
        let before = name_before(&moved).unwrap().0;
        // Not opened since, and cut short after any of its entries.
        for gone in [vec![], vec![identity_name(&own)], vec![identity_name(&own), before.clone()]] {
            *keyring.0.lock().unwrap() = all.clone();
            gone.iter().for_each(|name| drop(keyring.0.lock().unwrap().remove(name)));
            assert!(keyring.store_at(&moved).forget_anchor().unwrap());
            let left = keyring.0.lock().unwrap().clone();
            assert!(left.len() == 3 && !left.keys().any(|name| name.contains("profiles") || *name == identity_name(&own)), "{left:?}");
        }
    }

    #[test]
    fn erasing_after_a_debugger_is_off_until_turned_on_and_signed() {
        let (_d, anchor, store) = setup();
        assert!(!store.erase().unwrap());
        assert!(!inner(&store).0.iter().any(|(k, _)| k == "erase"), "an older Chatty reads the store as long as it is off");
        store.set_erase(true).unwrap();
        assert!(reopen(&store, &anchor).erase().unwrap());
        store.set_erase(false).unwrap();
        assert!(!reopen(&store, &anchor).erase().unwrap());
        let mut fields = State::new("alice", key()).payload().as_object().unwrap().to_vec();
        fields.push(("erase".into(), Value::Bool(false))); // never written so
        assert!(State::parse(&Value::Object(fields)).is_err());
    }

    #[test]
    fn what_earlier_versions_anchored_still_counts() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap(); // so that its name is the resolved one from the start (Windows' temp folder has two)
        let keyring = FakeKeyring::default();
        let store = keyring.store_at(&home);
        let own = *store.create("alice", b"pw").unwrap().public();
        let old = fs::read(home.join(STORE)).unwrap();
        store.add_contact("bob", key()).unwrap();
        // As they left it: an entry for the path, none for the identity, or one that is behind.
        let entries = || keyring.0.lock().unwrap();
        let newest = entries()[&anchor_name(&home)].clone();
        for left in [None, Some(format!("1:{}", hex::encode(crypto::sha256(&old))))] {
            entries().remove(&identity_name(&own));
            if let Some(left) = left {
                entries().insert(identity_name(&own), left);
            }
            let new = fs::read(home.join(STORE)).unwrap();
            fs::write(home.join(STORE), &old).unwrap();
            assert!(keyring.store_at(&home).unlock(b"pw").is_err());
            fs::write(home.join(STORE), &new).unwrap();
            keyring.store_at(&home).unlock(b"pw").unwrap();
            assert_eq!(entries()[&identity_name(&own)], newest);
        }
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

    /// An earlier version saved an onion name with a dot at its end as it was typed.
    #[test]
    fn a_saved_onion_name_with_a_final_dot_is_still_read() {
        let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        let mut value = Relay { host: onion.to_owned(), port: 1, fingerprint: None }.to_value();
        let Value::Object(members) = &mut value else { panic!() };
        members.iter_mut().find(|(k, _)| k == "host").unwrap().1 = Value::str(format!("{onion}."));
        assert_eq!(Relay::from_value(&value).unwrap().host, onion);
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
    fn the_tor_setting_is_signed_and_left_out_when_off() {
        let (_d, anchor, store) = setup();
        assert_eq!(store.tor().unwrap(), None);
        // off: the file holds no "tor" at all, so it reads as before
        assert!(!inner(&store).0.iter().any(|(k, _)| k == "tor"));
        let setting = TorSetting { socks: "127.0.0.1:9050".parse().unwrap() };
        store.set_tor(Some(setting)).unwrap();
        assert_eq!(reopen(&store, &anchor).tor().unwrap(), Some(setting));
        // someone who can write the file but not sign it cannot turn Tor off
        edit_store(&store, |members| members.retain(|(k, _)| k != "tor"));
        assert!(store.tor().is_err());
        assert!(reopen_fails(&store, &anchor));
    }

    fn reopen_fails(store: &KeyStore, anchor: &MemoryAnchor) -> bool {
        let fresh = store_at(&store.home, anchor);
        fresh.unlock(b"secret passphrase").is_err() || fresh.tor().is_err()
    }

    #[test]
    fn tor_settings_are_read_strictly() {
        let good = Value::object([("socks", Value::str("127.0.0.1:9050"))]);
        assert!(TorSetting::from_value(&good).is_ok());
        assert!(TorSetting::from_value(&Value::object([("socks", Value::str("[::1]:9150"))])).is_ok());
        for bad in [
            Value::object([("socks", Value::str("127.0.0.1"))]),
            Value::object([("socks", Value::str("localhost:9050"))]),
            Value::object([("socks", Value::str("127.000.0.1:9050"))]),
            Value::object([("socks", Value::str("127.0.0.1:9050")), ("extra", Value::Null)]),
            Value::object([("socks", Value::int(9050))]),
            Value::Null,
        ] {
            assert!(TorSetting::from_value(&bad).is_err(), "{bad:?}");
        }
        assert!(Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, None).is_ok());
        assert!(Relay::new("expyuzz4wqqyqhjn.onion", 7878, None).is_err()); // version 2, switched off in 2021
    }

    const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    fn inbox() -> Relay {
        Relay::new(ONION, 7878, Some([7; 32])).unwrap()
    }

    /// Another well-formed one (the name's checksum is left to Tor).
    fn other_inbox(byte: u8) -> Relay {
        let name = format!("{}{}", (b'a' + byte) as char, &ONION[1..]);
        Relay::new(&name, 7878, Some([byte; 32])).unwrap()
    }

    #[test]
    fn an_inbox_is_one_persons_and_never_your_own() {
        let (_d, anchor, store) = setup();
        for name in ["bob", "carol"] {
            store.add_contact(name, key()).unwrap();
        }
        store.set_direct(Some(inbox())).unwrap();
        // the same name or the same certificate is the same inbox, whatever the rest
        let same_name = Relay::new(ONION, 1234, Some([9; 32])).unwrap();
        let same_certificate = |known: &Relay| Relay { fingerprint: known.fingerprint, ..other_inbox(5) };
        for own in [inbox(), same_name, same_certificate(&inbox())] {
            assert!(store.set_inbox("bob", Some(own)).unwrap_err().0.contains("your own"));
        }
        store.set_inbox("bob", Some(other_inbox(1))).unwrap();
        for bobs in [other_inbox(1), same_certificate(&other_inbox(1))] {
            assert!(store.set_inbox("carol", Some(bobs)).unwrap_err().0.contains("saved for bob"));
        }
        assert_eq!(store.inboxes().unwrap(), BTreeMap::from([("bob".to_string(), other_inbox(1))]));
        // bob's own again, on another port: his to change
        store.set_inbox("bob", Some(Relay { port: 99, ..other_inbox(1) })).unwrap();
        store.set_inbox("carol", Some(other_inbox(2))).unwrap();

        // while relay-free mode is off nobody knows which one is yours: turning it on tells
        store.set_direct(None).unwrap();
        store.set_inbox("carol", Some(inbox())).unwrap();
        store.set_direct(Some(inbox())).unwrap();
        assert!(store.take_warnings()[0].contains("carol"));
        assert_eq!(reopen(&store, &anchor).inboxes().unwrap().into_keys().collect::<Vec<_>>(), ["bob"]);
    }

    #[test]
    fn wrong_inboxes_saved_by_earlier_versions_are_not_used() {
        let (_d, anchor, store) = setup();
        for name in ["bob", "carol", "dave", "erin"] {
            store.add_contact(name, key()).unwrap();
        }
        // as an earlier version saved it: signed, and unchecked
        let mut state = store.load().unwrap();
        state.direct = Some(inbox());
        for (name, inbox) in [("bob", inbox()), ("carol", other_inbox(1)), ("dave", other_inbox(1)), ("erin", other_inbox(2))] {
            state.inboxes.insert(name.into(), inbox);
        }
        store.save(state).unwrap();
        let fresh = reopen(&store, &anchor);
        assert_eq!(fresh.inboxes().unwrap(), BTreeMap::from([("erin".to_string(), other_inbox(2))]));
        assert_eq!((fresh.contacts().unwrap().len(), fresh.direct().unwrap()), (4, Some(inbox())));
        let warnings = fresh.take_warnings();
        assert!(warnings.len() == 1 && warnings[0].contains("bob and carol and dave"), "{warnings:?}");
        // the next change leaves them out of the file
        fresh.set_watch(false).unwrap();
        assert!(reopen(&store, &anchor).take_warnings().is_empty());
    }

    #[test]
    fn a_missing_key_never_costs_the_contact_list() {
        let (_d, anchor, store) = setup();
        store.add_contact("bob", key()).unwrap();
        let (key_file, list) = (store.home.join(IDENTITY), store.home.join(STORE));
        let (saved_key, saved_list) = (fs::read(&key_file).unwrap(), fs::read(&list).unwrap());
        fs::remove_file(&key_file).unwrap();
        let again = store_at(&store.home, &anchor);
        for e in [again.can_create().unwrap_err(), again.create("mallory", b"secret passphrase").map(drop).unwrap_err()] {
            assert!(e.0.contains("identity.key is missing") && e.0.contains("backup"), "{e}");
        }
        assert!(again.unlock(b"secret passphrase").map(drop).unwrap_err().0.contains("restore it from a backup"));
        assert!(!again.exists() && fs::read(&list).unwrap() == saved_list);
        // the key is back: so is everything
        fs::write(&key_file, saved_key).unwrap();
        assert_eq!(reopen(&store, &anchor).contacts().unwrap().len(), 1);
        // the list moved away on purpose: a new start, and the copy of the old one is not lost either
        fs::remove_file(&key_file).unwrap();
        fs::rename(&list, store.home.join("mine")).unwrap();
        again.can_create().unwrap();
        again.create("alice2", b"secret passphrase").unwrap();
        assert_eq!(fs::read(store.home.join("store.last.old1")).unwrap(), saved_list);
        assert!(reopen(&store, &anchor).contacts().unwrap().is_empty());
    }

    #[test]
    fn a_setup_cut_short_does_not_block_the_next_one() {
        let (_d, anchor, store) = setup();
        for round in 1..=2 {
            let left = fs::read(store.home.join(STORE)).unwrap();
            fs::remove_file(store.home.join(IDENTITY)).unwrap();
            let again = store_at(&store.home, &anchor);
            again.create("alice", b"secret passphrase").unwrap();
            assert_eq!(fs::read(store.home.join(format!("store.json.old{round}"))).unwrap(), left);
            assert!(again.take_warnings()[0].contains("store.json.old"));
        }
        // a list from before versions is at version 1 once sealed, and one with contacts is no leftover
        let own = store_at(&store.home, &anchor);
        let identity = own.unlock(b"secret passphrase").unwrap();
        for (name, contacts) in [("a", BTreeMap::from([("b".to_string(), key())])), ("a", BTreeMap::new())] {
            let nobody = contacts.is_empty();
            let state = State { version: 1, contacts, ..State::new(name, *identity.public()) };
            fs::write(store.home.join(STORE), sign_and_seal(&state, &identity, &store_key(&identity)).unwrap()).unwrap();
            let saved = fs::read(store.home.join(IDENTITY)).unwrap();
            fs::remove_file(store.home.join(IDENTITY)).unwrap();
            assert_eq!(store_at(&store.home, &anchor).can_create().is_ok(), nobody);
            fs::write(store.home.join(IDENTITY), saved).unwrap();
        }
        fs::remove_file(store.home.join(IDENTITY)).unwrap();
        fs::write(store.home.join(STORE), b"{\"version\": 1}").unwrap();
        assert!(store_at(&store.home, &anchor).can_create().is_err());
    }

    #[test]
    fn restoring_an_old_list_shows_what_changes_and_never_lowers_the_anchor() {
        let (_d, anchor, store) = setup();
        let path = store.home.join(STORE);
        let (bob, carol, new_carol) = (key(), key(), key());
        store.add_contact("bob", bob).unwrap();
        store.add_contact("carol", carol).unwrap();
        store.create_group("friends", &["bob".into(), "carol".into()]).unwrap();
        store.set_inbox("carol", Some(other_inbox(1))).unwrap();
        let old = fs::read(&path).unwrap();
        store.remove_contact("bob").unwrap();
        let between = fs::read(&path).unwrap();
        store.remove_contact("carol").unwrap();
        store.add_contact("carol", new_carol).unwrap();
        store.add_contact("dave", key()).unwrap();
        store.set_tor(Some(TorSetting { socks: "127.0.0.1:9050".parse().unwrap() })).unwrap();
        let newest = anchor.load(&key()).unwrap().unwrap().0;

        fs::write(&path, &old).unwrap();
        let again = store_at(&store.home, &anchor);
        // asked, and refused: nothing changes, and nothing is trusted
        let mut shown = None;
        let refused = again.reanchor_if(b"secret passphrase", |restored| {
            shown = Some(restored.clone());
            false
        });
        assert!(refused.is_err() && again.contacts().is_err());
        assert_eq!((fs::read(&path).unwrap() == old, anchor.load(&key()).unwrap().unwrap().0), (true, newest));
        let shown = shown.unwrap();
        assert!(shown.compared);
        assert_eq!(
            shown.lines,
            [
                format!("bob is a contact again (safety number {})", bob.fingerprint()),
                format!("carol has another key: safety number {}, not {}", carol.fingerprint(), new_carol.fingerprint()),
                "dave is no longer a contact".into(),
                format!("carol's inbox is {}", relay_text(&other_inbox(1))),
                "group friends is there again: bob, carol".into(),
                "reaching relays only through Tor: off (it was: on (127.0.0.1:9050))".into(),
            ]
        );

        again.reanchor(b"secret passphrase").unwrap();
        assert!(again.take_warnings()[0].contains("bob is a contact again"));
        assert_eq!(again.contacts().unwrap().into_keys().collect::<Vec<_>>(), ["bob", "carol"]);
        assert_eq!(anchor.load(&key()).unwrap().unwrap().0, newest + 1);
        // a chat that is running takes it too, and copies newer than the restored one stay refused
        assert_eq!(store.contacts().unwrap().len(), 2);
        fs::write(&path, &between).unwrap();
        assert!(store_at(&store.home, &anchor).unlock(b"secret passphrase").is_err());
        fs::write(&path, &old).unwrap();
        assert!(store_at(&store.home, &anchor).unlock(b"secret passphrase").is_err());
    }

    #[test]
    fn without_the_newest_list_all_that_the_old_one_holds_is_shown() {
        let (_d, anchor, store) = setup();
        let path = store.home.join(STORE);
        store.add_contact("bob", key()).unwrap();
        let old = fs::read(&path).unwrap();
        store.remove_contact("bob").unwrap();
        let shown = |anchor: &MemoryAnchor| {
            let mut shown = None;
            let _ = store_at(&store.home, anchor).reanchor_if(b"secret passphrase", |restored| {
                shown = Some(restored.clone());
                false
            });
            shown.unwrap()
        };
        fs::write(&path, &old).unwrap();
        // no anchor: a newer copy with your signature still says what changed
        assert!(shown(&MemoryAnchor::default()).compared);
        // the whole folder restored, or a copy that is not yours: only the anchor knows there was a newer one
        for copy in [old.as_slice(), b"{}"] {
            fs::write(store.home.join(LAST), copy).unwrap();
            let shown = shown(&anchor);
            assert!(!shown.compared && shown.lines[0].starts_with("contact bob (safety number "), "{shown}");
            assert!(shown.to_string().contains("nothing can be compared"));
        }
        // a store that is the newest changes nothing
        reopen_after_reanchor(&store, &anchor);
        let same = shown(&anchor);
        assert!(same.compared && same.lines.is_empty(), "{same}");
    }

    #[test]
    fn the_copy_alone_shows_an_old_list_and_keeps_older_ones_out() {
        let (_d, _a, store) = setup();
        let path = store.home.join(STORE);
        let mut lists = Vec::new();
        for name in ["bob", "carol", "dave"] {
            store.add_contact(name, key()).unwrap();
            lists.push(fs::read(&path).unwrap());
        }
        let last = fs::read(store.home.join(LAST)).unwrap();
        // no anchor remembers anything: the old list opens, but you are told, and the copy stays
        fs::write(&path, &lists[0]).unwrap();
        let anchor = MemoryAnchor::default();
        assert!(reopen(&store, &anchor).take_warnings()[0].contains("older than the last one saved here"));
        assert!(fs::read(store.home.join(LAST)).unwrap() == last);
        let again = store_at(&store.home, &anchor);
        again.reanchor(b"secret passphrase").unwrap();
        assert!(again.take_warnings()[0].contains("carol is no longer a contact"));
        // an anchor that had missed the newest does not let the one between back in
        fs::write(&path, &lists[1]).unwrap();
        assert!(store_at(&store.home, &anchor).unlock(b"secret passphrase").is_err());
        // without any anchor, the newest itself is not called old
        fs::write(&path, &last).unwrap();
        fs::write(store.home.join(LAST), &last).unwrap();
        let again = store_at(&store.home, &MemoryAnchor::default());
        again.reanchor(b"secret passphrase").unwrap();
        assert!(again.take_warnings()[0].contains("has the same contacts"));
    }

    fn reopen_after_reanchor(store: &KeyStore, anchor: &MemoryAnchor) {
        store_at(&store.home, anchor).reanchor(b"secret passphrase").unwrap();
        reopen(store, anchor);
    }

    #[test]
    fn the_copy_to_compare_with_is_made_at_unlock_too() {
        let (_d, anchor, store) = setup();
        fs::remove_file(store.home.join(LAST)).unwrap(); // an earlier version saved last
        reopen(&store, &anchor);
        assert_eq!(fs::read(store.home.join(LAST)).unwrap(), fs::read(store.home.join(STORE)).unwrap());
    }

    #[test]
    fn an_absurd_anchor_does_not_lock_you_out() {
        let (_d, anchor, store) = setup();
        for version in [u64::MAX, u64::MAX - 1] {
            anchor.store(&key(), version, &"0".repeat(64)).unwrap();
            let again = store_at(&store.home, &anchor);
            assert!(again.unlock(b"secret passphrase").is_err());
            again.reanchor(b"secret passphrase").unwrap();
            again.set_watch(false).unwrap();
            reopen(&store, &anchor);
        }
    }

    #[test]
    fn inboxes_are_signed_belong_to_contacts_and_are_left_out_when_none() {
        let (_d, anchor, store) = setup();
        assert!(store.inboxes().unwrap().is_empty() && store.direct().unwrap().is_none());
        // none: the file holds neither field, so it reads as before
        assert!(!inner(&store).0.iter().any(|(k, _)| k == "inboxes" || k == "direct"));
        // only a contact's, and only an onion service with its certificate
        assert!(store.set_inbox("bob", Some(inbox())).is_err());
        store.add_contact("bob", key()).unwrap();
        for bad in [Relay::new(ONION, 7878, None).unwrap(), Relay::new("relay.example.org", 7878, Some([7; 32])).unwrap()] {
            assert!(store.set_inbox("bob", Some(bad.clone())).is_err());
            assert!(store.set_direct(Some(bad)).is_err());
        }
        store.set_inbox("bob", Some(inbox())).unwrap();
        store.set_direct(Some(other_inbox(1))).unwrap();
        let fresh = reopen(&store, &anchor);
        assert_eq!(fresh.inbox("bob").unwrap(), Some(inbox()));
        assert_eq!(fresh.direct().unwrap(), Some(other_inbox(1)));
        // someone who can write the file but not sign it cannot take relay-free mode away
        edit_store(&store, |members| members.retain(|(k, _)| k != "direct"));
        assert!(reopen_fails(&store, &anchor));
    }

    #[test]
    fn looking_at_devices_is_on_until_turned_off_and_signed() {
        let (_d, anchor, store) = setup();
        assert!(store.devices().unwrap() && reopen(&store, &anchor).devices().unwrap());
        store.set_devices(false).unwrap();
        assert!(!reopen(&store, &anchor).devices().unwrap());
        // off along with the spy tools, it stays off when those are looked for again
        store.set_watch(false).unwrap();
        assert!(!inner(&store).0.iter().any(|(k, _)| k == "devices"));
        store.set_watch(true).unwrap();
        assert!(!reopen(&store, &anchor).devices().unwrap());
        // nobody else can switch it on
        edit_store(&store, |members| members.iter_mut().filter(|(k, _)| k == "devices").for_each(|(_, v)| *v = Value::Bool(true)));
        assert!(reopen_fails(&store, &anchor));
    }

    #[test]
    fn a_list_from_before_devices_were_looked_at_by_default_follows_the_choice_about_programs() {
        let mut old = State::new("alice", key());
        for watch in [true, false] {
            (old.watch, old.devices) = (watch, false);
            let Value::Object(mut fields) = old.payload() else { panic!("not an object") };
            fields.retain(|(k, _)| k != "devices");
            assert_eq!(State::parse(&Value::Object(fields)).unwrap().devices, watch);
        }
    }

    #[test]
    fn whether_to_watch_is_signed_and_in_the_file_only_when_off() {
        let (_d, anchor, store) = setup();
        assert!(store.watch().unwrap() && !inner(&store).0.iter().any(|(k, _)| k == "watch"));
        store.set_watch(false).unwrap();
        assert!(!reopen(&store, &anchor).watch().unwrap());
        store.set_watch(true).unwrap();
        assert!(reopen(&store, &anchor).watch().unwrap() && !inner(&store).0.iter().any(|(k, _)| k == "watch"));
        // nobody else can switch it off
        edit_store(&store, |members| members.push(("watch".into(), Value::Bool(false))));
        assert!(reopen_fails(&store, &anchor));
    }

    #[test]
    fn how_chatty_protects_itself_is_signed_and_in_the_file_only_when_chosen() {
        let (_d, anchor, store) = setup();
        let there = |store: &KeyStore| inner(store).0.iter().any(|(k, _)| k == "protection");
        assert!(store.protection().unwrap() == Protection::default() && !there(&store));
        let chosen =
            Protection { agreed: Some(true), cover: false, lock_away: true, lock_after: 0, clear_after: 15, own_tor: true, keyring: true };
        store.change_protection(|protection| *protection = chosen).unwrap();
        assert_eq!(reopen(&store, &anchor).protection().unwrap(), chosen);
        store.change_protection(|protection| *protection = Protection::default()).unwrap();
        assert!(reopen(&store, &anchor).protection().unwrap() == Protection::default() && !there(&store));
        // nobody else can turn anything off
        edit_store(&store, |members| members.push(("protection".into(), Value::object([("cover", Value::Bool(false))]))));
        assert!(reopen_fails(&store, &anchor));
    }

    #[test]
    fn only_a_protection_that_makes_sense_is_read() {
        let read = |fields: Vec<(&str, Value)>| Protection::from_value(&Value::object(fields));
        assert_eq!(read(vec![("lock_after", Value::int(5))]), Some(Protection { lock_after: 5, ..Protection::default() }));
        for wrong in [
            vec![],
            vec![("cover", Value::int(0))],
            vec![("agreed", Value::int(1))],
            vec![("lock_after", Value::Bool(false))],
            vec![("lock_after", Value::Int(-1))],
            vec![("clear_after", Value::int(Protection::MOST_MINUTES + 1))],
            vec![("other", Value::Bool(true))],
        ] {
            assert_eq!(read(wrong.clone()), None, "{wrong:?}");
        }
    }

    #[test]
    fn removing_a_contact_forgets_their_inbox() {
        let (_d, anchor, store) = setup();
        store.add_contact("bob", key()).unwrap();
        store.set_inbox("bob", Some(inbox())).unwrap();
        store.remove_contact("bob").unwrap();
        assert!(store.inboxes().unwrap().is_empty());
        assert!(!inner(&store).0.iter().any(|(k, _)| k == "inboxes"));
        // forgetting one, as setting one, is saved
        store.add_contact("bob", key()).unwrap();
        store.set_inbox("bob", Some(inbox())).unwrap();
        store.set_inbox("bob", None).unwrap();
        assert!(reopen(&store, &anchor).inboxes().unwrap().is_empty());
    }

    #[test]
    fn inboxes_and_the_mode_are_read_strictly() {
        let bob = key();
        let base = |extra: Vec<(&str, Value)>| {
            let mut fields = vec![
                ("username", Value::str("alice")),
                ("public_key", Value::str(key().hex())),
                ("contacts", Value::object([("bob", Value::str(bob.hex()))])),
                ("groups", Value::object::<[(&str, Value); 0], &str>([])),
                ("relay", Value::Null),
            ];
            fields.extend(extra);
            Value::object(fields)
        };
        let good = base(vec![
            ("inboxes", Value::object([("bob", inbox().to_value())])),
            ("direct", Value::object([("inbox", other_inbox(1).to_value())])),
        ]);
        let state = State::parse(&good).unwrap();
        assert_eq!(state.inboxes.get("bob"), Some(&inbox()));
        assert_eq!(
            state.payload(),
            Value::object(
                good.as_object().unwrap().iter().cloned().chain([("devices".into(), Value::Bool(true)), ("version".into(), Value::int(0))])
            )
        );
        let not_inbox = Relay::new("relay.example.org", 7878, Some([7; 32])).unwrap().to_value();
        for bad in [
            ("inboxes", Value::object::<[(&str, Value); 0], &str>([])),
            ("inboxes", Value::object([("carol", inbox().to_value())])),
            ("inboxes", Value::object([("bob", not_inbox.clone())])),
            ("inboxes", Value::object([("bob", Relay::new(ONION, 7878, None).unwrap().to_value())])),
            ("inboxes", Value::Null),
            ("direct", Value::Null),
            ("direct", inbox().to_value()),
            ("direct", Value::object([("inbox", not_inbox.clone())])),
            ("direct", Value::object([("inbox", inbox().to_value()), ("extra", Value::Null)])),
        ] {
            assert!(State::parse(&base(vec![bad.clone()])).is_err(), "{bad:?}");
        }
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
        // Unlocking sealed it, as a change (version 1).
        assert_eq!(anchor.load(&key()).unwrap().unwrap().0, 1);
        assert!(json::parse(&fs::read(store.home.join(STORE)).unwrap()).unwrap().get("sealed").is_some());
        fresh.add_contact("bob", key()).unwrap();
        assert_eq!(anchor.load(&key()).unwrap().unwrap().0, 2);
    }

    /// A folder that 0.6.0 made: two contacts with inboxes, and a group.
    #[test]
    fn a_store_from_0_6_keeps_its_contacts_who_have_no_keys_yet() {
        let dir = tempfile::tempdir().unwrap();
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/upgrade/0.6.0/alice");
        for name in [IDENTITY, STORE] {
            write_private(&dir.path().join(name), &fs::read(from.join(name)).unwrap()).unwrap();
        }
        let store = store_at(dir.path(), &MemoryAnchor::default());
        store.unlock(b"a tall green lamp sings").unwrap();
        let before = store.snapshot().unwrap();
        assert_eq!((before.contacts.len(), before.inboxes.len()), (2, 2));
        assert!(before.clients.is_empty() && before.client_salt.is_none());
        assert_eq!(fs::read(dir.path().join(STORE)).unwrap(), fs::read(from.join(STORE)).unwrap(), "read, and not changed");
        assert!(store.access(&before).unwrap().friends.is_empty(), "until new codes are swapped, nobody finds you");
        // It goes on from there.
        store.set_address("bob", before.inboxes["bob"].clone(), client(1)).unwrap();
        let after = store.snapshot().unwrap();
        assert_eq!((&after.contacts, &after.inboxes, &after.groups), (&before.contacts, &before.inboxes, &before.groups));
        assert_eq!(store.access(&after).unwrap().friends, [client(1)].into());
    }

    #[test]
    fn nothing_is_written_into_a_home_that_is_being_erased() {
        let (_d, anchor, store) = setup();
        let home = store.home.clone();
        let other = tempfile::tempdir().unwrap();
        let before = fs::read(home.join(STORE)).unwrap();
        fs::remove_file(home.join(LOCK)).unwrap();
        erasing(&home);
        assert!(store.add_contact("bob", key()).is_err() && store_at(&home, &anchor).snapshot().is_err());
        assert!(make_private_dir(&home.join("inbox/tor/friends")).is_err());
        assert!(!home.join(LOCK).exists() && !home.join("inbox").exists());
        assert_eq!(fs::read(home.join(STORE)).unwrap(), before);
        make_private_dir(&other.path().join("inbox")).unwrap();
    }

    fn client(byte: u8) -> ClientKey {
        ClientSecret::new(|secret| *secret = [byte; 32]).public()
    }

    #[test]
    fn your_invite_is_signed_and_its_key_is_yours_for_good_but_in_no_file() {
        let (_d, anchor, store) = setup();
        assert!(store.invite().unwrap_err().0.contains("no address"));
        assert_eq!(store.snapshot().unwrap().client_salt, None);
        store.set_direct(Some(inbox())).unwrap();
        let invite = store.invite().unwrap();
        assert_eq!(Invite::decode(&invite.encode()).unwrap(), invite);
        assert_eq!((invite.key, &invite.inbox), (store.public_key().unwrap(), &inbox()));
        let fresh = reopen(&store, &anchor);
        assert_eq!(fresh.invite().unwrap(), invite, "the same code each time");
        let snapshot = fresh.snapshot().unwrap();
        let secret = fresh.access(&snapshot).unwrap().secret.unwrap();
        assert_eq!(secret.public(), invite.client);
        // Someone else with the same salt has another key: it takes your identity too.
        let (_d2, _a2, other) = setup();
        assert_ne!(other.client_secret(&snapshot.client_salt.unwrap()).unwrap().public(), invite.client);
        fresh.drop_private_key();
        assert_eq!(fresh.invite().unwrap(), invite, "the one made before");
        let never = reopen(&store, &anchor);
        never.drop_private_key();
        assert!(never.invite().unwrap_err().is_locked());
        assert_eq!(fresh.access(&snapshot).unwrap().secret.unwrap().public(), invite.client);
    }

    #[test]
    fn a_contacts_key_goes_with_them_and_is_read_strictly() {
        let (_d, anchor, store) = setup();
        assert!(store.set_address("bob", inbox(), client(1)).unwrap_err().0.contains("no contact"));
        store.add_contact("bob", key()).unwrap();
        assert!(store.set_address("bob", inbox(), [0; 32]).unwrap_err().0.contains("weak"));
        store.set_address("bob", inbox(), client(1)).unwrap();
        let both = store.snapshot().unwrap();
        assert_eq!(*reopen(&store, &anchor).snapshot().unwrap(), *both, "saved");
        store.set_address("bob", inbox(), client(2)).unwrap();
        let new = store.snapshot().unwrap();
        assert_eq!(store.access(&new).unwrap().friends, [client(2)].into(), "in place of the one before");
        assert_eq!(changes(&both, &new), ["bob finds your inbox with another key"]);
        store.set_inbox("bob", Some(other_inbox(3))).unwrap();
        assert!(store.snapshot().unwrap().clients.is_empty(), "an address without a key takes it away");
        assert!(contents(&store.snapshot().unwrap()).contains(&"cannot find your inbox: bob".to_owned()));
        store.set_address("bob", inbox(), client(1)).unwrap();
        store.remove_contact("bob").unwrap();
        let gone = store.snapshot().unwrap();
        assert!(gone.clients.is_empty() && store.access(&gone).unwrap().friends.is_empty());

        let mut state = State::new("alice", store.public_key().unwrap());
        state.contacts.insert("bob".into(), key());
        let with = |field: &'static str, value: Value| {
            let Value::Object(mut members) = state.payload() else { panic!() };
            members.push((field.into(), value));
            State::parse(&Value::Object(members))
        };
        let clients = |name: &'static str, key: String| with("clients", Value::object([(name, Value::str(key))]));
        assert_eq!(clients("bob", hex::encode(client(1))).unwrap().clients["bob"], client(1));
        assert!(with("client_salt", Value::str("ab".repeat(32))).is_ok());
        for bad in [
            clients("carol", hex::encode(client(1))), // not a contact
            clients("bob", hex::encode([0; 32])),
            clients("bob", hex::encode(client(1)).to_uppercase()),
            clients("bob", hex::encode([1; 31])),
            with("clients", Value::object::<[(&str, Value); 0], &str>([])),
            with("client_salt", Value::Null),
            with("client_salt", Value::str("AB".repeat(32))),
        ] {
            assert!(bad.is_err());
        }
    }

    #[test]
    fn reading_goes_on_without_the_private_key() {
        let (_d, _a, store) = setup();
        store.drop_private_key();
        assert!(store.contacts().is_ok());
        assert!(store.add_contact("bob", key()).unwrap_err().0.contains("unlock"));
    }

    #[test]
    fn the_store_is_sealed_so_it_names_no_one() {
        let (_d, anchor, store) = setup();
        store.add_contact("bobthebuilder", key()).unwrap();
        store.create_group("knittingclub", &["bobthebuilder".into()]).unwrap();
        store.set_relay(Some(Relay::new("relay.example.org", 7878, None).unwrap())).unwrap();
        let raw = String::from_utf8(fs::read(store.home.join(STORE)).unwrap()).unwrap();
        for name in ["bobthebuilder", "knittingclub", "alice", "relay.example.org", "contacts"] {
            assert!(!raw.contains(name), "store.json shows {name:?}: {raw}");
        }
        // The relay's way: only the public key and the sealing key are kept.
        let relay = reopen(&store, &anchor);
        relay.drop_private_key();
        assert!(relay.contact("bobthebuilder").unwrap().is_some());
        // Sealed under the version: the outside version cannot be changed alone.
        let path = store.home.join(STORE);
        let text = raw.replace("\"version\": 4", "\"version\": 5");
        assert_ne!(text, raw);
        fs::write(&path, text).unwrap();
        assert!(store_at(&store.home, &anchor).unlock(b"secret passphrase").is_err());
    }

    #[test]
    fn a_plain_store_from_before_sealing_is_sealed_once() {
        let (_d, anchor, store) = setup();
        let bob = key();
        store.add_contact("bob", bob).unwrap();
        // Write it back as earlier versions did: the signed document itself.
        let (members, _) = inner(&store);
        let plain = json::dumps_pretty(&Value::Object(members)).unwrap();
        fs::write(store.home.join(STORE), &plain).unwrap();
        anchor.store(&key(), 2, &hex::encode(crypto::sha256(plain.as_bytes()))).unwrap();
        let fresh = reopen(&store, &anchor);
        assert_eq!(fresh.contact("bob").unwrap(), Some(bob));
        let raw = fs::read_to_string(store.home.join(STORE)).unwrap();
        // Quoted: base64 has no quotes, but may spell "bob" by chance.
        assert!(raw.contains("\"sealed\"") && !raw.contains("\"bob\""), "{raw}");
        assert_eq!(anchor.load(&key()).unwrap().unwrap().0, 3);
        // The plain copy put back is an old copy now.
        fs::write(store.home.join(STORE), &plain).unwrap();
        assert!(store_at(&store.home, &anchor).unlock(b"secret passphrase").unwrap_err().0.contains("one change behind"));
    }

    #[cfg(unix)]
    #[test]
    fn open_permissions_are_fixed_with_a_warning() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let (_d, anchor, store) = setup();
        fs::set_permissions(store.home.join(IDENTITY), fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(store.home.join(STORE), fs::Permissions::from_mode(0o660)).unwrap();
        fs::set_permissions(&store.home, fs::Permissions::from_mode(0o777)).unwrap();
        let fresh = reopen(&store, &anchor);
        assert_eq!((mode(&store.home), mode(&store.home.join(IDENTITY)), mode(&store.home.join(STORE))), (0o700, 0o600, 0o600));
        let warnings = fresh.take_warnings();
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("identity.key") && w.contains("mode 644") && w.contains("guess your passphrase")));
        assert!(warnings.iter().any(|w| w.contains("mode 777") && w.contains("replaced files")));
        assert!(fresh.take_warnings().is_empty()); // told once
    }

    #[cfg(windows)]
    #[test]
    fn a_home_that_other_accounts_can_open_is_told() {
        let (_d, anchor, store) = setup();
        let access = |change: &[&str]| {
            let done = std::process::Command::new("icacls").arg(&store.home).args(change).output().unwrap();
            assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stdout));
        };
        let me = format!("{}\\{}", std::env::var("USERDOMAIN").unwrap(), std::env::var("USERNAME").unwrap());
        access(&["/inheritance:r", "/grant:r", &format!("{me}:(OI)(CI)F")]);
        assert_eq!(reopen(&store, &anchor).take_warnings(), Vec::<String>::new());
        access(&["/grant", "*S-1-1-0:(OI)(CI)R"]); // everyone
        let warnings = reopen(&store, &anchor).take_warnings();
        assert!(warnings.len() == 1 && warnings[0].contains("other accounts"), "{warnings:?}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_other_users_files_are_refused() {
        let (dir, anchor, store) = setup();
        let moved = dir.path().join("elsewhere.key");
        fs::rename(store.home.join(IDENTITY), &moved).unwrap();
        std::os::unix::fs::symlink(&moved, store.home.join(IDENTITY)).unwrap();
        let e = store_at(&store.home, &anchor).unlock(b"secret passphrase").unwrap_err();
        assert!(e.0.contains("symbolic link"), "{e}");
        fs::remove_file(store.home.join(IDENTITY)).unwrap();
        fs::rename(&moved, store.home.join(IDENTITY)).unwrap();
        // Only root can give a file away: test that where we can.
        if crate::hardening::euid() == 0 {
            std::os::unix::fs::chown(store.home.join(IDENTITY), Some(12345), None).unwrap();
            let e = store_at(&store.home, &anchor).unlock(b"secret passphrase").unwrap_err();
            assert!(e.0.contains("belongs to another user"), "{e}");
            std::os::unix::fs::chown(store.home.join(IDENTITY), Some(0), None).unwrap();
            std::os::unix::fs::chown(&store.home, Some(12345), None).unwrap();
            let e = store_at(&store.home, &anchor).unlock(b"secret passphrase").unwrap_err();
            assert!(e.0.contains("belongs to another user"), "{e}");
            std::os::unix::fs::chown(&store.home, Some(0), None).unwrap();
        }
        reopen(&store, &anchor);
    }

    #[test]
    fn changes_need_the_lock() {
        let (_d, _a, store) = setup();
        fs::remove_file(store.home.join(LOCK)).unwrap();
        fs::create_dir(store.home.join(LOCK)).unwrap(); // cannot be opened as a file
        let e = store.add_contact("bob", key()).unwrap_err();
        assert!(e.0.contains("cannot lock") && e.is_unavailable(), "{e:?}");
        assert!(store.contacts().unwrap().is_empty()); // reading goes on
        store_at(&store.home, &MemoryAnchor::default()).unlock(b"secret passphrase").unwrap();
        // and unlocking
    }

    #[test]
    fn of_two_creating_at_once_exactly_one_succeeds() {
        for _ in 0..5 {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            let start = Arc::new(std::sync::Barrier::new(2));
            let racers: Vec<_> = ["alice", "mallory"]
                .into_iter()
                .map(|name| {
                    let (home, start) = (home.clone(), start.clone());
                    std::thread::spawn(move || {
                        let store = store_at(&home, &MemoryAnchor::default());
                        start.wait();
                        store.create(name, b"pw").map(|_| name)
                    })
                })
                .collect();
            let results: Vec<_> = racers.into_iter().map(|r| r.join().unwrap()).collect();
            let winners: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
            assert_eq!(winners.len(), 1, "{results:?}");
            assert!(results.iter().any(|r| r.as_ref().is_err_and(|e| e.0.contains("already exists"))));
            // The store is the winner's, whole.
            let store = KeyStore::with_anchor(&home, Box::new(NullAnchor));
            store.unlock(b"pw").unwrap();
            assert_eq!(&store.username().unwrap(), *winners[0]);
        }
    }

    /// Counts how often the anchor is read; can be made to fail.
    #[derive(Clone, Default)]
    struct CountingAnchor {
        inner: MemoryAnchor,
        loads: Arc<std::sync::atomic::AtomicUsize>,
        failing: Arc<std::sync::atomic::AtomicBool>,
    }

    impl RollbackAnchor for CountingAnchor {
        fn load(&self, own: &PublicIdentity) -> Result<Option<(u64, String)>, KeyStoreError> {
            self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(KeyStoreError::unavailable("the keyring is locked"));
            }
            self.inner.load(own)
        }
        fn store(&self, own: &PublicIdentity, version: u64, digest: &str) -> Result<(), KeyStoreError> {
            self.inner.store(own, version, digest)
        }
    }

    #[test]
    fn lookups_are_cached_but_follow_every_change() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = CountingAnchor::default();
        let store = KeyStore::with_anchor(dir.path().join("home"), Box::new(anchor.clone())).with_kdf_cost(SCRYPT_LOG_N_MIN);
        store.create("alice", b"pw").unwrap();
        let bob = key();
        store.add_contact("bob", bob).unwrap();
        let loads = || anchor.loads.load(std::sync::atomic::Ordering::SeqCst);
        let before = loads();
        let started = std::time::Instant::now();
        for _ in 0..1000 {
            let snapshot = store.snapshot().unwrap();
            assert_eq!(snapshot.member("bob"), Some(bob));
            assert_eq!(snapshot.member("alice"), Some(snapshot.public_key));
            assert_eq!(store.contact("bob").unwrap(), Some(bob));
        }
        let seconds = started.elapsed().as_secs() as usize;
        assert!(loads() - before <= 1 + seconds, "{} anchor reads for 2000 lookups", loads() - before);
        // A change made by another process is seen at once.
        let elsewhere = KeyStore::with_anchor(&store.home, Box::new(anchor.clone()));
        elsewhere.unlock(b"pw").unwrap();
        elsewhere.remove_contact("bob").unwrap();
        assert_eq!(store.snapshot().unwrap().member("bob"), None);
        // So is an old copy put back, even within the second.
        let old = fs::read(store.home.join(STORE)).unwrap();
        elsewhere.add_contact("carol", key()).unwrap();
        assert!(store.contact("carol").unwrap().is_some());
        fs::write(store.home.join(STORE), &old).unwrap();
        assert!(store.contacts().unwrap_err().0.contains("one change behind"));
    }

    #[test]
    fn a_store_that_cannot_be_read_now_is_not_a_store_without_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = CountingAnchor::default();
        let store = KeyStore::with_anchor(dir.path().join("home"), Box::new(anchor.clone())).with_kdf_cost(SCRYPT_LOG_N_MIN);
        store.create("alice", b"pw").unwrap();
        store.add_contact("bob", key()).unwrap();
        anchor.failing.store(true, std::sync::atomic::Ordering::SeqCst);
        let fresh = KeyStore::with_anchor(&store.home, Box::new(anchor.clone()));
        let e = fresh.unlock(b"pw").unwrap_err();
        assert!(e.is_unavailable(), "{e:?}");
        anchor.failing.store(false, std::sync::atomic::Ordering::SeqCst);
        fresh.unlock(b"pw").unwrap();
        edit_store(&fresh, |m| m.retain(|(k, _)| k != "signature"));
        let e = fresh.contacts().unwrap_err();
        assert!(!e.is_unavailable(), "{e:?}");
    }

    #[test]
    fn a_chat_keeps_its_contacts_while_the_keyring_is_locked() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = CountingAnchor::default();
        let store = KeyStore::with_anchor(dir.path().join("home"), Box::new(anchor.clone())).with_kdf_cost(SCRYPT_LOG_N_MIN);
        store.create("alice", b"pw").unwrap();
        let bob = key();
        store.add_contact("bob", bob).unwrap();
        assert_eq!(store.contact("bob").unwrap(), Some(bob));
        let old = fs::read(store.home.join(STORE)).unwrap();
        let elsewhere = KeyStore::with_anchor(&store.home, Box::new(anchor.clone()));
        elsewhere.unlock(b"pw").unwrap();
        let lock = |locked| anchor.failing.store(locked, Ordering::SeqCst);
        let a_while_later = || store.cache.lock().unwrap().as_mut().unwrap().checked -= RECHECK + RETRY;

        lock(true);
        a_while_later();
        let before = anchor.loads.load(Ordering::SeqCst);
        for _ in 0..100 {
            assert_eq!(store.contact("bob").unwrap(), Some(bob));
        }
        assert_eq!(anchor.loads.load(Ordering::SeqCst), before + 1, "each time could show a prompt");
        a_while_later();
        store.contacts().unwrap();
        let warnings = store.take_warnings();
        assert!(warnings.len() == 1 && warnings[0].contains("the keyring is locked"), "said once: {warnings:?}");

        // Open again, a change made elsewhere counts at once.
        lock(false);
        elsewhere.remove_contact("bob").unwrap();
        assert_eq!(store.contact("bob").unwrap(), None);
        // A copy that cannot be compared now is not used, whatever it is...
        lock(true);
        fs::write(store.home.join(STORE), &old).unwrap();
        assert_eq!(store.contact("bob").unwrap(), None);
        lock(false);
        a_while_later();
        assert!(store.contacts().unwrap_err().0.contains("one change behind"));
        // ...and one that cannot be trusted is refused, as ever.
        lock(true);
        fs::write(store.home.join(STORE), b"{}").unwrap();
        assert!(!store.contacts().unwrap_err().is_unavailable());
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

    #[test]
    fn bridges_are_kept_signed_and_a_store_without_them_has_no_such_field() {
        let (_d, anchor, store) = setup();
        assert_eq!(store.bridges().unwrap(), None);
        let (state, ..) = store.verified().unwrap();
        assert!(state.payload().get("bridges").is_none(), "a Chatty that does not know the field can read it");
        let lines = "snowflake\n192.0.2.1:443 AAAA";
        store.set_bridges(Some(lines)).unwrap();
        assert_eq!(reopen(&store, &anchor).bridges().unwrap().as_deref(), Some(lines));
        for bad in ["", "caf\u{e9}", "a\0b", "a\rb", &"a".repeat(MAX_BRIDGES_TEXT + 1)] {
            assert!(store.set_bridges(Some(bad)).is_err());
        }
        assert_eq!(store.bridges().unwrap().as_deref(), Some(lines), "a refused list changes nothing");
        store.set_bridges(None).unwrap();
        assert_eq!(reopen(&store, &anchor).bridges().unwrap(), None);
    }

    /// What Chatty 0.5.0 wrote for "alice", with the passphrase "made by 0.5.0".
    const FROM_0_5_0: [(&str, &str); 2] = [
        (
            IDENTITY,
            r#"{
  "format": "chatty-identity-v1",
  "kdf": "scrypt",
  "n": 131072,
  "salt": "yGKGpTj2KUdssH7/3buGpw==",
  "nonce": "BnIMKL2Olvg9keM5",
  "ciphertext": "G95RWcAK7ubJ39ZaQfNt3e4EB8TYcDsrcLVZkFkqi5Ctsl8LHqx0wNEsIuz5yx4f"
}"#,
        ),
        (
            STORE,
            r#"{
  "sealed": "+5hy0wQ/XvOMvo+2oNyaLkKBzVdvMOka3rMrx25+5QHha62btFHYv2Iir+mr2ENNYu0AllEPe1zN3pyd1xRVSPVM0mKscCHa0GhmknnlwQoCVIHelBRqZAIYTkeRSHv2qnG7irlSffXjmaYu6zbrhQaRwaSZlpFiMBqsIaRhG258XXIWKy5yI4F154YkJ7Zh4uKZVPAaj+pmXZdd9ybrf1yWp43X7nS5MxSw5RlEtN3frpJlukS5OfiB/0TYj/7g0w1G7OdTU47w85XAk8rQI/73Z0fKgxjWq4v3VcLabHgnv3Yi8BTnbvpdYvoCfgy/w1jkvTYHGcMz0Q9b2akhec6u726gFjvwAOp4xc9xMfiWEFhRkaISW1wsjQhF4o6zYNfH4ieCywTz/MqpS/TTKbjPrMaYoTHpYtriGLgesZnpOuzrFbqBEg0mXxeGlwiSYLr8srJUce2Q8FK9yJNctvpOJu1iVBaAX9AmOWri6kJG5vz4BlRBkJpvP70Wng==",
  "version": 1
}"#,
        ),
    ];

    /// A store whose key can be tied to a (pretended) computer.
    fn tieable(home: &Path, anchor: &MemoryAnchor, keeper: &MemoryKeeper) -> KeyStore {
        store_at(home, anchor).with_keeper(Box::new(keeper.clone()))
    }

    const PASS: &[u8] = b"secret passphrase";

    #[test]
    fn a_home_from_0_5_0_opens_and_can_be_tied() {
        let dir = tempfile::tempdir().unwrap();
        let (anchor, keeper) = (MemoryAnchor::default(), MemoryKeeper::default());
        for (name, text) in FROM_0_5_0 {
            write_private(&dir.path().join(name), text.as_bytes()).unwrap();
        }
        let store = tieable(dir.path(), &anchor, &keeper);
        let own = *store.unlock(b"made by 0.5.0").unwrap().public();
        assert_eq!(store.username().unwrap(), "alice");
        assert!(!store.is_tied().unwrap());
        assert_eq!(fs::read_to_string(dir.path().join(IDENTITY)).unwrap(), FROM_0_5_0[0].1, "opening it never changes it");
        let (device, _) = store.new_device().unwrap();
        store.tie(b"made by 0.5.0", &device).unwrap();
        assert!(store.is_tied().unwrap());
        assert_eq!(*tieable(dir.path(), &anchor, &keeper).unlock(b"made by 0.5.0").unwrap().public(), own);
    }

    #[test]
    fn a_copy_of_a_tied_key_opens_elsewhere_only_with_the_recovery_code() {
        let dir = tempfile::tempdir().unwrap();
        let (anchor, keeper) = (MemoryAnchor::default(), MemoryKeeper::default());
        let store = tieable(dir.path(), &anchor, &keeper);
        let (device, code) = store.new_device().unwrap();
        let own = *store.create_tied("alice", PASS, Some(&device)).unwrap().public();
        assert_eq!(*tieable(dir.path(), &anchor, &keeper).unlock(PASS).unwrap().public(), own);

        let without = store_at(dir.path(), &anchor);
        assert!(without.unlock(PASS).unwrap_err().to_string().contains("no keyring was found here"));
        let elsewhere = MemoryKeeper::default();
        let copy = tieable(dir.path(), &anchor, &elsewhere);
        assert!(copy.unlock(PASS).unwrap_err().to_string().contains("chatty recover"));
        assert!(copy.recover(&RecoveryCode::generate(), PASS, false).is_err());
        assert!(copy.recover(&code, b"wrong", false).unwrap_err().to_string().contains("Caps Lock"));
        assert!(elsewhere.0.lock().unwrap().is_empty(), "nothing is kept before both are right");
        copy.recover(&code, PASS, false).unwrap();
        assert_eq!(*copy.unlock(PASS).unwrap().public(), own);

        // A computer with no keyring: the passphrase alone, from then on.
        without.recover(&code, PASS, true).unwrap();
        assert!(!without.is_tied().unwrap());
        assert_eq!(*without.unlock(PASS).unwrap().public(), own);
        assert!(without.recover(&code, PASS, false).unwrap_err().to_string().contains("not tied"));
    }

    #[test]
    fn a_damaged_secret_in_the_keyring_is_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let (anchor, keeper) = (MemoryAnchor::default(), MemoryKeeper::default());
        let store = tieable(dir.path(), &anchor, &keeper);
        let (device, code) = store.new_device().unwrap();
        store.create_tied("alice", PASS, Some(&device)).unwrap();
        keeper.0.lock().unwrap().insert(device.name(), [0; 32]);
        assert!(store.unlock(PASS).is_err());
        store.recover(&code, PASS, false).unwrap();
        store.unlock(PASS).unwrap();
    }

    #[test]
    fn a_new_passphrase_replaces_the_old_and_the_recovery_code_stays() {
        let dir = tempfile::tempdir().unwrap();
        let (anchor, keeper) = (MemoryAnchor::default(), MemoryKeeper::default());
        let store = tieable(dir.path(), &anchor, &keeper);
        store.create("alice", PASS).unwrap();
        assert!(store.change_passphrase(b"wrong", b"next").is_err());
        assert!(store.change_passphrase(PASS, b"").is_err());
        store.change_passphrase(PASS, b"next").unwrap();
        assert!(store.unlock(PASS).is_err());
        store.unlock(b"next").unwrap();
        let (device, code) = store.new_device().unwrap();
        store.tie(b"next", &device).unwrap();
        store.change_passphrase(b"next", PASS).unwrap();
        assert!(store.unlock(b"next").is_err());
        store.unlock(PASS).unwrap();
        let copy = tieable(dir.path(), &anchor, &MemoryKeeper::default());
        copy.recover(&code, PASS, false).unwrap();
        copy.unlock(PASS).unwrap();
    }

    #[test]
    fn a_new_recovery_code_ends_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let (anchor, keeper) = (MemoryAnchor::default(), MemoryKeeper::default());
        let store = tieable(dir.path(), &anchor, &keeper);
        let (device, old) = store.new_device().unwrap();
        store.create_tied("alice", PASS, Some(&device)).unwrap();
        store.discard_device(&device);
        store.unlock(PASS).expect("a secret in use is not discarded");
        let (next, new) = store.new_device().unwrap();
        store.tie(PASS, &next).unwrap();
        assert_eq!(keeper.0.lock().unwrap().keys().cloned().collect::<Vec<_>>(), [next.name()]);
        store.unlock(PASS).unwrap();
        assert!(store.recover(&old, PASS, false).is_err());
        store.recover(&new, PASS, false).unwrap();
        // One that was made and not wanted leaves nothing behind.
        let (unused, _) = store.new_device().unwrap();
        store.discard_device(&unused);
        assert_eq!(keeper.0.lock().unwrap().len(), 1);
    }

    /// A keyring that notes how everything looks before and after each change
    /// to it: what a power cut there would leave.
    struct Photographer {
        keeper: MemoryKeeper,
        home: PathBuf,
        seen: Arc<Mutex<Vec<(Vec<u8>, HashMap<String, [u8; 32]>)>>>,
    }

    impl Photographer {
        fn look(&self) {
            let file = fs::read(self.home.join(IDENTITY)).unwrap();
            self.seen.lock().unwrap().push((file, self.keeper.0.lock().unwrap().clone()));
        }
    }

    impl DeviceKeeper for Photographer {
        fn get(&self, name: &str) -> Result<Option<crypto::DeviceSecret>, KeyStoreError> {
            self.keeper.get(name)
        }
        fn set(&self, name: &str, secret: &crypto::DeviceSecret) -> Result<(), KeyStoreError> {
            self.look();
            self.keeper.set(name, secret)?;
            self.look();
            Ok(())
        }
        fn forget(&self, name: &str) -> Result<(), KeyStoreError> {
            self.look();
            self.keeper.forget(name)?;
            self.look();
            Ok(())
        }
    }

    #[test]
    fn a_power_cut_at_any_step_leaves_a_key_that_opens() {
        let dir = tempfile::tempdir().unwrap();
        let (anchor, keeper, seen) = (MemoryAnchor::default(), MemoryKeeper::default(), Arc::default());
        store_at(dir.path(), &anchor).create("alice", PASS).unwrap();
        let camera = Photographer { keeper: keeper.clone(), home: dir.path().into(), seen: Arc::clone(&seen) };
        let store = store_at(dir.path(), &anchor).with_keeper(Box::new(camera));
        for _ in 0..2 {
            let (device, _) = store.new_device().unwrap();
            store.tie(PASS, &device).unwrap();
        }
        let seen = std::mem::take(&mut *seen.lock().unwrap());
        assert_eq!(seen.len(), 6, "two secrets made, one forgotten");
        for (file, secrets) in seen {
            let there = tempfile::tempdir().unwrap();
            for name in [STORE, LAST] {
                fs::copy(dir.path().join(name), there.path().join(name)).unwrap();
            }
            write_private(&there.path().join(IDENTITY), &file).unwrap();
            // ... and one that was being written.
            fs::write(there.path().join("identity.key.tmp"), &file[..file.len() / 2]).unwrap();
            let keeper = MemoryKeeper(Arc::new(Mutex::new(secrets)));
            let after = tieable(there.path(), &anchor, &keeper);
            after.unlock(PASS).unwrap();
            let (device, _) = after.new_device().unwrap();
            after.tie(PASS, &device).unwrap(); // and it can be done again
            after.unlock(PASS).unwrap();
        }
    }

    /// The two names of a key file while it is replaced.
    fn key_names(home: &Path) -> (PathBuf, PathBuf) {
        (home.join(IDENTITY), home.join(OLD_IDENTITY))
    }

    #[test]
    fn the_key_file_from_before_is_overwritten() {
        const NEW: &[u8] = b"another passphrase than before";
        let (_dir, _, store) = setup();
        let (key, old) = key_names(&store.home);
        let before = fs::read(&key).unwrap();
        // Who has it open still sees what is left of it on the disk.
        let mut held = File::open(&key).unwrap();
        let changed = store.change_passphrase(PASS, NEW);
        #[cfg(windows)] // (there nothing takes the place of a file that somebody has open, in every version)
        if changed.is_err() {
            drop(held);
            store.unlock(PASS).unwrap();
            store.change_passphrase(PASS, NEW).unwrap();
            assert!(!is_there(&old));
            return;
        }
        changed.unwrap();
        let mut left = Vec::new();
        std::io::Read::read_to_end(&mut held, &mut left).unwrap();
        assert_eq!(left, vec![0; before.len()]);
        assert!(!is_there(&old));
        assert_eq!(store.take_warnings(), Vec::<String>::new());
        assert!(store.unlock(PASS).is_err());
        store.unlock(NEW).unwrap();
    }

    #[test]
    fn a_power_cut_while_the_key_file_is_overwritten_leaves_one_that_opens() {
        const NEW: &[u8] = b"another passphrase than before";
        let mut steps = 0;
        for power in 0.. {
            let (_dir, _, store) = setup();
            let (key, old) = key_names(&store.home);
            let identity = store.unlock(PASS).unwrap();
            let blob = store.seal_key(&identity, NEW, None).unwrap();
            let mut left: u32 = power;
            let done = replace_and_overwrite(&key, &old, &blob, &mut || {
                left = left.checked_sub(1).ok_or(ErrorKind::Interrupted)?;
                Ok::<_, std::io::Error>(())
            });
            let (opens, not) = if fs::read(&key).unwrap() == blob { (NEW, PASS) } else { (PASS, NEW) };
            assert_eq!(done.is_ok(), opens == NEW, "cut at {power}");
            // The next unlock finds what is left, and doesn't take the key in use for it.
            store.unlock(opens).unwrap();
            assert!(!is_there(&old), "cut at {power}");
            store.unlock(opens).unwrap();
            assert!(store.unlock(not).is_err());
            store.change_passphrase(opens, b"a third passphrase after that").unwrap(); // and it can be done again
            store.unlock(b"a third passphrase after that").unwrap();
            steps = power;
            if matches!(done, Ok(Overwritten::Yes)) {
                break;
            }
        }
        assert_eq!(steps, 4, "a second name, the new file, the zeros, the second name gone");
    }

    #[test]
    fn a_copy_of_the_key_file_that_is_not_chattys_is_left_and_named() {
        let (dir, _, store) = setup();
        let (key, old) = key_names(&store.home);
        let backup = dir.path().join("backup.key");
        fs::hard_link(&key, &backup).unwrap();
        let before = fs::read(&key).unwrap();
        store.change_passphrase(PASS, b"another passphrase than before").unwrap();
        assert_eq!(fs::read(&backup).unwrap(), before);
        let said = store.take_warnings();
        assert!(said.iter().any(|warning| warning.contains("another name")), "{said:?}");
        // Nor is what a planted link leads to.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&backup, &old).unwrap();
            store.unlock(b"another passphrase than before").unwrap();
            assert_eq!(fs::read(&backup).unwrap(), before);
        }
        assert!(!is_there(&old));
    }

    /// A keyring that fails, or keeps nothing.
    struct BadKeeper(bool);

    impl DeviceKeeper for BadKeeper {
        fn get(&self, _: &str) -> Result<Option<crypto::DeviceSecret>, KeyStoreError> {
            Ok(None)
        }
        fn set(&self, _: &str, _: &crypto::DeviceSecret) -> Result<(), KeyStoreError> {
            if self.0 {
                Ok(())
            } else {
                Err(KeyStoreError::unavailable("locked"))
            }
        }
        fn forget(&self, _: &str) -> Result<(), KeyStoreError> {
            Ok(())
        }
    }

    #[test]
    fn a_keyring_that_does_not_keep_the_secret_ties_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = MemoryAnchor::default();
        store_at(dir.path(), &anchor).create("alice", PASS).unwrap();
        for forgets in [true, false] {
            let store = store_at(dir.path(), &anchor).with_keeper(Box::new(BadKeeper(forgets)));
            assert!(store.new_device().is_err());
            let device = DeviceKey::generate(&RecoveryCode::generate()).unwrap();
            assert!(store.tie(PASS, &device).is_err());
            assert!(!store.is_tied().unwrap());
            store.unlock(PASS).unwrap();
        }
    }
}
