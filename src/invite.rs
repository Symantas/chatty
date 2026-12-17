// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Invite codes: one copy-pasteable line with everything a friend needs.
//!
//! ```text
//! chatty1.<base64url of: payload, then a 4-byte checksum>
//!
//! payload  = len(username) username public_key(32) [relay]
//! relay    = len(host) host port(2, big-endian) has_fingerprint(0|1) [fingerprint(32)]
//! ```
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
const CHECKSUM_DOMAIN: &[u8] = b"chatty/invite/v1";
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub username: String,
    pub key: PublicIdentity,
    pub relay: Option<Relay>,
}

impl Invite {
    pub fn new(username: &str, key: PublicIdentity, relay: Option<Relay>) -> Invite {
        Invite { username: username.to_owned(), key, relay }
    }

    pub fn encode(&self) -> String {
        let mut payload = field(self.username.as_bytes());
        payload.extend_from_slice(self.key.raw());
        if let Some(relay) = &self.relay {
            payload.extend(field(relay.host.as_bytes()));
            payload.extend_from_slice(&relay.port.to_be_bytes());
            match relay.fingerprint {
                Some(fingerprint) => {
                    payload.push(1);
                    payload.extend_from_slice(&fingerprint);
                }
                None => payload.push(0),
            }
        }
        payload.extend_from_slice(&checksum(&payload));
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(payload))
    }

    /// Parse a code strictly: anything malformed or mistyped is an error.
    ///
    /// Spaces and line breaks are left out first: a long code is often broken
    /// over lines when it is copied from a terminal or an e-mail. They carry
    /// nothing (they are not in the alphabet), and the checksum still has to
    /// match the rest exactly.
    pub fn decode(text: &str) -> Result<Invite, InviteError> {
        let compact: String = text.chars().filter(|c| !(c.is_whitespace() || ('\x1c'..='\x1f').contains(c))).collect();
        let payload = unarmor(&compact)?;
        Self::parse(&payload).map_err(|e| InviteError(format!("this invite code is not valid ({e})")))
    }

    fn parse(payload: &[u8]) -> Result<Invite, String> {
        let mut reader = Reader { data: payload, pos: 0 };
        let username = std::str::from_utf8(reader.field()?).map_err(|_| "the name is not text")?.to_owned();
        check_username("username", &username).map_err(|e| e.to_string())?;
        let key = PublicIdentity::from_raw(reader.take(KEY_SIZE)?).map_err(|e| e.to_string())?;
        let mut relay = None;
        if !reader.done() {
            let host = std::str::from_utf8(reader.field()?).map_err(|_| "the relay's name is not text")?.to_owned();
            let port = u16::from_be_bytes(reader.take(2)?.try_into().expect("2 bytes"));
            let fingerprint = match reader.take(1)? {
                [0] => None,
                [1] => Some(reader.take(32)?.try_into().expect("32 bytes")),
                _ => return Err("bad relay certificate flag".into()),
            };
            relay = Some(Relay::new(&host, port, fingerprint)?);
        }
        if !reader.done() {
            return Err("unexpected data at the end".into());
        }
        Ok(Invite { username, key, relay })
    }
}

fn field(data: &[u8]) -> Vec<u8> {
    let mut out = vec![u8::try_from(data.len()).expect("names are short")];
    out.extend_from_slice(data);
    out
}

fn checksum(payload: &[u8]) -> [u8; CHECKSUM_SIZE] {
    let digest = sha256(&[CHECKSUM_DOMAIN, payload].concat());
    digest[..CHECKSUM_SIZE].try_into().expect("4 bytes")
}

fn unarmor(text: &str) -> Result<Vec<u8>, InviteError> {
    let typo = || InviteError("this is not a complete Chatty invite code; check it was copied exactly".into());
    let Some(body) = text.strip_prefix(PREFIX) else {
        return Err(InviteError(format!("a Chatty invite code starts with '{PREFIX}'")));
    };
    let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| typo())?;
    // Only the canonical spelling: no padding, spaces, or bits that decoding ignores.
    if URL_SAFE_NO_PAD.encode(&raw) != body || raw.len() <= CHECKSUM_SIZE {
        return Err(typo());
    }
    let (payload, sum) = raw.split_at(raw.len() - CHECKSUM_SIZE);
    if sum != checksum(payload) {
        return Err(typo());
    }
    Ok(payload.to_vec())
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
        let mut raw = payload.to_vec();
        raw.extend_from_slice(&checksum(payload));
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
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
    fn whitespace_from_copying_is_ignored_and_checked() {
        let i = invite(None);
        let code = i.encode();
        let broken = format!("  {}\n{} \r\n", &code[..20], &code[20..]);
        assert_eq!(Invite::decode(&broken).unwrap(), i);
    }

    #[test]
    fn every_single_character_typo_is_caught() {
        let code = invite(Some(Relay::new("relay.example.org", 7878, Some([3; 32])).unwrap())).encode();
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
