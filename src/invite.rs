// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Invite codes: one copy-pasteable line with everything a friend needs.
//!
//! ```text
//! chatty1.<base64url of: payload, then a 4-byte checksum>
//!
//! payload  = len(username) username public_key(32) [relay]
//! relay    = len(host) host port(2, big-endian) has_fingerprint(0|1) [fingerprint(32)]
//!
//! chatty2.<base64url of: payload2, then a 4-byte checksum>
//!
//! payload2 = len(username) username public_key(32) inbox
//! inbox    = len(host) host port(2, big-endian) fingerprint(32)    host: a .onion
//! ```
//!
//! A `chatty2.` code is from someone in relay-free mode: the address in it is
//! their own inbox, not a relay to share. It is a new version on purpose: a
//! Chatty from before relay-free mode refuses it (it only knows `chatty1.`),
//! instead of taking the inbox for a relay and moving you onto it. The checksum
//! differs too, so no code reads as both versions.
//!
//! An invite is public, like the public key in it: it grants nothing. What
//! makes the key trustworthy is comparing its safety number with your friend in
//! person or on a call, which `chatty add` insists on. The checksum only
//! catches copy-and-paste typos; anyone can make a code with a valid checksum.
//! The relay part tells you where your friend chats. A forged one could send
//! you to someone else's relay, which could then see who you talk to and when
//! (never what you say, which is end-to-end encrypted); `chatty add` shows it
//! and asks before replacing a relay you already use.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::crypto::{sha256, PublicIdentity, KEY_SIZE};
use crate::keystore::Relay;
use crate::protocol::check_username;

pub const PREFIX: &str = "chatty1.";
/// Codes from someone in relay-free mode, with their inbox.
pub const INBOX_PREFIX: &str = "chatty2.";
const CHECKSUM_DOMAIN: &[u8] = b"chatty/invite/v1";
const INBOX_CHECKSUM_DOMAIN: &[u8] = b"chatty/invite/v2";
const CHECKSUM_SIZE: usize = 4;

/// Not a valid invite code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteError(pub String);

impl fmt::Display for InviteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InviteError {}

/// Where the friend in an invite is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// A relay they chat on, which you may share.
    Relay(Relay),
    /// Their own inbox: they are in relay-free mode.
    Inbox(Relay),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub username: String,
    pub key: PublicIdentity,
    pub place: Option<Place>,
}

impl Invite {
    pub fn new(username: &str, key: PublicIdentity, relay: Option<Relay>) -> Invite {
        Invite { username: username.to_owned(), key, place: relay.map(Place::Relay) }
    }

    /// An invite to your inbox, for relay-free mode. `inbox` must pass
    /// [`Relay::check_inbox`] (as the store makes sure of it).
    pub fn with_inbox(username: &str, key: PublicIdentity, inbox: Relay) -> Invite {
        Invite { username: username.to_owned(), key, place: Some(Place::Inbox(inbox)) }
    }

    /// The relay this friend chats on, if the code names one.
    pub fn relay(&self) -> Option<&Relay> {
        match &self.place {
            Some(Place::Relay(relay)) => Some(relay),
            _ => None,
        }
    }

    /// This friend's inbox, if they are in relay-free mode.
    pub fn inbox(&self) -> Option<&Relay> {
        match &self.place {
            Some(Place::Inbox(inbox)) => Some(inbox),
            _ => None,
        }
    }

    pub fn encode(&self) -> String {
        let mut payload = field(self.username.as_bytes());
        payload.extend_from_slice(self.key.raw());
        let (prefix, domain) = match &self.place {
            None => (PREFIX, CHECKSUM_DOMAIN),
            Some(Place::Relay(relay)) => {
                payload.extend(address(relay));
                match relay.fingerprint {
                    Some(fingerprint) => {
                        payload.push(1);
                        payload.extend_from_slice(&fingerprint);
                    }
                    None => payload.push(0),
                }
                (PREFIX, CHECKSUM_DOMAIN)
            }
            Some(Place::Inbox(inbox)) => {
                payload.extend(address(inbox));
                // an inbox always has one (Relay::check_inbox)
                payload.extend_from_slice(&inbox.fingerprint.unwrap_or_default());
                (INBOX_PREFIX, INBOX_CHECKSUM_DOMAIN)
            }
        };
        payload.extend_from_slice(&checksum(domain, &payload));
        format!("{prefix}{}", URL_SAFE_NO_PAD.encode(payload))
    }

    /// Parse a code strictly: anything malformed or mistyped is an error.
    ///
    /// Spaces and line breaks are left out first: a long code is often broken
    /// over lines when it is copied from a terminal or an e-mail. They carry
    /// nothing (they are not in the alphabet), and the checksum still has to
    /// match the rest exactly.
    pub fn decode(text: &str) -> Result<Invite, InviteError> {
        let compact: String = text.chars().filter(|c| !(c.is_whitespace() || ('\x1c'..='\x1f').contains(c))).collect();
        let (payload, inbox) = unarmor(&compact)?;
        Self::parse(&payload, inbox).map_err(|e| InviteError(format!("this invite code is not valid ({e})")))
    }

    fn parse(payload: &[u8], inbox: bool) -> Result<Invite, String> {
        let mut reader = Reader { data: payload, pos: 0 };
        let username = std::str::from_utf8(reader.field()?).map_err(|_| "the name is not text")?.to_owned();
        check_username("username", &username).map_err(|e| e.to_string())?;
        let key = PublicIdentity::from_raw(reader.take(KEY_SIZE)?).map_err(|e| e.to_string())?;
        let mut place = None;
        if inbox {
            let (host, port) = reader.address()?;
            let fingerprint = reader.take(32)?.try_into().expect("32 bytes");
            let inbox = Relay::new(&host, port, Some(fingerprint))?;
            inbox.check_inbox()?;
            place = Some(Place::Inbox(inbox));
        } else if !reader.done() {
            let (host, port) = reader.address()?;
            let fingerprint = match reader.take(1)? {
                [0] => None,
                [1] => Some(reader.take(32)?.try_into().expect("32 bytes")),
                _ => return Err("bad relay certificate flag".into()),
            };
            place = Some(Place::Relay(Relay::new(&host, port, fingerprint)?));
        }
        if !reader.done() {
            return Err("unexpected data at the end".into());
        }
        Ok(Invite { username, key, place })
    }
}

fn address(relay: &Relay) -> Vec<u8> {
    let mut out = field(relay.host.as_bytes());
    out.extend_from_slice(&relay.port.to_be_bytes());
    out
}

fn field(data: &[u8]) -> Vec<u8> {
    let mut out = vec![u8::try_from(data.len()).expect("names are short")];
    out.extend_from_slice(data);
    out
}

fn checksum(domain: &[u8], payload: &[u8]) -> [u8; CHECKSUM_SIZE] {
    let digest = sha256(&[domain, payload].concat());
    digest[..CHECKSUM_SIZE].try_into().expect("4 bytes")
}

/// The payload, and whether it is an inbox code (`chatty2.`).
fn unarmor(text: &str) -> Result<(Vec<u8>, bool), InviteError> {
    let typo = || InviteError("this is not a complete Chatty invite code; check it was copied exactly".into());
    let (body, inbox, domain) = if let Some(body) = text.strip_prefix(PREFIX) {
        (body, false, CHECKSUM_DOMAIN)
    } else if let Some(body) = text.strip_prefix(INBOX_PREFIX) {
        (body, true, INBOX_CHECKSUM_DOMAIN)
    } else if newer_version(text) {
        return Err(InviteError("this invite code is from a newer version of Chatty: update Chatty, then add it".into()));
    } else {
        return Err(InviteError(format!("a Chatty invite code starts with '{PREFIX}' or '{INBOX_PREFIX}'")));
    };
    let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| typo())?;
    // Only the canonical spelling: no padding, spaces, or bits that decoding ignores.
    if URL_SAFE_NO_PAD.encode(&raw) != body || raw.len() <= CHECKSUM_SIZE {
        return Err(typo());
    }
    let (payload, sum) = raw.split_at(raw.len() - CHECKSUM_SIZE);
    if sum != checksum(domain, payload) {
        return Err(typo());
    }
    Ok((payload.to_vec(), inbox))
}

/// "chatty3." and on: a code this version cannot read, but a later one may.
fn newer_version(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("chatty") else { return false };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0 && rest[digits..].starts_with('.') && !rest.starts_with('0')
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], String> {
        if self.pos + size > self.data.len() {
            return Err("the code is cut short".into());
        }
        let chunk = &self.data[self.pos..self.pos + size];
        self.pos += size;
        Ok(chunk)
    }

    fn field(&mut self) -> Result<&'a [u8], String> {
        let len = self.take(1)?[0] as usize;
        self.take(len)
    }

    fn address(&mut self) -> Result<(String, u16), String> {
        let host = std::str::from_utf8(self.field()?).map_err(|_| "the relay's name is not text")?.to_owned();
        let port = u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes"));
        Ok((host, port))
    }

    fn done(&self) -> bool {
        self.pos == self.data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;

    fn invite(relay: Option<Relay>) -> Invite {
        Invite::new("alice", *Identity::generate().public(), relay)
    }

    fn armor(payload: &[u8]) -> String {
        armor_as(PREFIX, CHECKSUM_DOMAIN, payload)
    }

    fn armor_as(prefix: &str, domain: &[u8], payload: &[u8]) -> String {
        let mut raw = payload.to_vec();
        raw.extend_from_slice(&checksum(domain, payload));
        format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw))
    }

    const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    fn inbox() -> Relay {
        Relay::new(ONION, 7878, Some([5; 32])).unwrap()
    }

    #[test]
    fn roundtrip_with_and_without_a_relay() {
        for relay in
            [None, Some(Relay::new("relay.example.org", 7878, Some([3; 32])).unwrap()), Some(Relay::new("1.2.3.4", 1, None).unwrap())]
        {
            let i = invite(relay);
            let code = i.encode();
            assert!(code.starts_with(PREFIX) && !code.contains(char::is_whitespace) && !code.contains('='));
            assert_eq!(Invite::decode(&code).unwrap(), i);
        }
    }

    #[test]
    fn an_inbox_code_is_a_new_version_and_reads_back_as_an_inbox() {
        let i = Invite::with_inbox("alice", *Identity::generate().public(), inbox());
        let code = i.encode();
        assert!(code.starts_with(INBOX_PREFIX));
        let read = Invite::decode(&code).unwrap();
        assert_eq!(read, i);
        assert_eq!((read.inbox(), read.relay()), (Some(&inbox()), None));
        // the same address as a relay is an ordinary code, and stays a relay
        let shared = Invite::new("alice", i.key, Some(inbox()));
        assert!(shared.encode().starts_with(PREFIX));
        assert_eq!(Invite::decode(&shared.encode()).unwrap().relay(), Some(&inbox()));
        // one code never reads as the other version: the checksums differ
        let body = &code[INBOX_PREFIX.len()..];
        assert!(Invite::decode(&format!("{PREFIX}{body}")).is_err());
        let old = shared.encode();
        assert!(Invite::decode(&format!("{INBOX_PREFIX}{}", &old[PREFIX.len()..])).is_err());
    }

    #[test]
    fn an_inbox_is_an_onion_service_with_its_certificate() {
        let key = *Identity::generate().public();
        let head = [field(b"bob"), key.raw().to_vec()].concat();
        let inbox_code = |host: &[u8], tail: &[u8]| {
            armor_as(INBOX_PREFIX, INBOX_CHECKSUM_DOMAIN, &[head.clone(), field(host), vec![0x1e, 0xc6], tail.to_vec()].concat())
        };
        assert_eq!(Invite::decode(&inbox_code(ONION.as_bytes(), &[5; 32])).unwrap().inbox(), Some(&inbox()));
        for bad in [
            inbox_code(b"relay.example.org", &[5; 32]), // not an onion service
            inbox_code(ONION.as_bytes(), &[5; 31]),     // cut short
            inbox_code(ONION.as_bytes(), &[5; 33]),     // more after it
            inbox_code(b"expyuzz4wqqyqhjn.onion", &[5; 32]),
            armor_as(INBOX_PREFIX, INBOX_CHECKSUM_DOMAIN, &head), // no inbox at all
        ] {
            assert!(Invite::decode(&bad).unwrap_err().0.contains("not valid"), "{bad}");
        }
    }

    #[test]
    fn a_code_from_a_newer_chatty_says_so() {
        for newer in ["chatty3.AAAA", "chatty10.xyz"] {
            assert!(Invite::decode(newer).unwrap_err().0.contains("newer version"), "{newer}");
        }
        for other in ["chatty.AAAA", "chatty01.AAAA", "chattyx.AAAA", "chatty3AAAA"] {
            assert!(Invite::decode(other).unwrap_err().0.contains("starts with"), "{other}");
        }
    }

    #[test]
    fn whitespace_from_copying_is_ignored_and_checked() {
        let i = invite(None);
        let code = i.encode();
        let broken = format!("  {}\n{} \r\n", &code[..20], &code[20..]);
        assert_eq!(Invite::decode(&broken).unwrap(), i);
    }

    #[test]
    fn every_single_character_typo_is_caught() {
        let key = *Identity::generate().public();
        for code in [
            invite(Some(Relay::new("relay.example.org", 7878, Some([3; 32])).unwrap())).encode(),
            Invite::with_inbox("alice", key, inbox()).encode(),
        ] {
            every_typo_is_caught(&code);
        }
    }

    fn every_typo_is_caught(code: &str) {
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for pos in PREFIX.len()..code.len() {
            for c in alphabet.chars() {
                let mut typo: Vec<char> = code.chars().collect();
                if typo[pos] == c {
                    continue;
                }
                typo[pos] = c;
                let typo: String = typo.into_iter().collect();
                assert!(Invite::decode(&typo).is_err(), "{typo}");
            }
        }
        assert!(Invite::decode(&code[..code.len() - 1]).is_err());
    }

    #[test]
    fn malformed_codes_are_refused() {
        let good = invite(None).encode();
        for bad in ["", "chatty1.", "chatty2.AAAA", "hello", &good[PREFIX.len()..], &format!("{good}="), &format!("{good}!")] {
            assert!(Invite::decode(bad).is_err(), "{bad}");
        }
        assert!(Invite::decode("hello").unwrap_err().0.contains("starts with"));
    }

    #[test]
    fn codes_with_invalid_content_are_refused_even_with_a_valid_checksum() {
        let key = *Identity::generate().public();
        let ok = [field(b"bob"), key.raw().to_vec()].concat();
        assert!(Invite::decode(&armor(&ok)).is_ok());
        let bad_payloads = [
            [field(b"Bob"), key.raw().to_vec()].concat(),
            [field(b""), key.raw().to_vec()].concat(),
            [field(b"bob"), key.raw()[..31].to_vec()].concat(),
            [ok.clone(), vec![0]].concat(),
            [ok.clone(), field(b"relay.org"), vec![0, 0, 0]].concat(),
            [ok.clone(), field(b"Relay.org"), vec![0, 1, 0]].concat(),
            [ok.clone(), field(b"relay.org"), vec![0, 1, 2]].concat(),
            [ok.clone(), field(b"relay.org"), vec![0, 1, 1, 7]].concat(),
            [ok.clone(), field(b"relay.org"), vec![0, 1, 0, 9]].concat(),
        ];
        for payload in bad_payloads {
            assert!(Invite::decode(&armor(&payload)).unwrap_err().0.contains("not valid"), "{payload:?}");
        }
    }
}
