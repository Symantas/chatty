// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Invite codes: one copy-pasteable line with everything a friend needs.
//!
//! ```text
//! chatty3.<base64url of: payload, then the signature(64)>
//!
//! payload = len(username) username public_key(32) onion(35) port(2, big-endian)
//!           certificate_fingerprint(32) client_key(32)
//! ```
//!
//! `onion` is the inbox's `.onion` name, decoded from base32. `client_key` is the key your
//! friend's Tor finds inboxes with: you let it find yours by adding them
//! ([`crate::tor_auth`]). The signature is by `public_key`, over [`DOMAIN`] and the payload.
//!
//! An invite is public, like the keys in it: it grants nothing. Until its owner has added
//! you too, it does not even let you find their inbox. What makes the key trustworthy is
//! comparing its safety number with your friend in person or on a call, which `chatty add`
//! insists on. The signature then vouches for all the rest: whoever changes the address in
//! a code on its way to you needs a key of their own, and so has another safety number.
//! It does not say *when* a code was made, so a friend's older code passes too: that is
//! why Chatty asks before it replaces an address you have.
//!
//! Codes that start with `chatty1.` (with a relay, until 0.5) or `chatty2.` (with an inbox,
//! unsigned, until 0.6) are not read any more. An older Chatty refuses the new ones.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::crypto::{Identity, PublicIdentity, KEY_SIZE, SIGNATURE_SIZE};
use crate::keystore::Relay;
use crate::protocol::check_username;
use crate::tor_auth::{base32, check_client_key, from_base32, ClientKey};

pub const PREFIX: &str = "chatty3.";
/// The first number of a code that this version reads.
const VERSION: u32 = 3;
/// What an identity signs a code under: never anything else.
const DOMAIN: &[u8] = b"chatty/invite/v3";
const ONION: &str = ".onion";
/// An onion name, decoded: a key, a checksum and a version.
const ONION_SIZE: usize = 35;

/// Not a valid invite code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteError(pub String);

impl fmt::Display for InviteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InviteError {}

/// What a friend's code says. One that was decoded is signed by `key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub username: String,
    pub key: PublicIdentity,
    /// Where they are reached: an onion service, with its certificate.
    pub inbox: Relay,
    /// What lets them find your inbox, once you have added them.
    pub client: ClientKey,
    signature: [u8; SIGNATURE_SIZE],
}

impl Invite {
    /// Your invite. `inbox` must pass [`Relay::check_inbox`] (as the store makes sure of it).
    pub fn new(username: &str, identity: &Identity, inbox: Relay, client: ClientKey) -> Invite {
        let mut invite = Invite { username: username.to_owned(), key: *identity.public(), inbox, client, signature: [0; SIGNATURE_SIZE] };
        invite.signature = identity.sign(&[DOMAIN, &invite.payload()].concat());
        invite
    }

    fn payload(&self) -> Vec<u8> {
        let mut out = vec![u8::try_from(self.username.len()).expect("names are short")];
        out.extend_from_slice(self.username.as_bytes());
        out.extend_from_slice(self.key.raw());
        // an inbox always has both (Relay::check_inbox)
        out.extend(from_base32(self.inbox.host.trim_end_matches(ONION)).unwrap_or_default());
        out.extend_from_slice(&self.inbox.port.to_be_bytes());
        out.extend_from_slice(&self.inbox.fingerprint.unwrap_or_default());
        out.extend_from_slice(&self.client);
        out
    }

    pub fn encode(&self) -> String {
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode([&self.payload()[..], &self.signature].concat()))
    }

    /// Parse a code strictly: anything malformed, mistyped or changed is an error.
    ///
    /// Spaces and line breaks are left out first: a long code is often broken
    /// over lines when it is copied from a terminal or an e-mail. They carry
    /// nothing (they are not in the alphabet), and the signature still has to
    /// match the rest exactly.
    pub fn decode(text: &str) -> Result<Invite, InviteError> {
        let compact: String = text.chars().filter(|c| !(c.is_whitespace() || ('\x1c'..='\x1f').contains(c))).collect();
        let raw = unarmor(&compact)?;
        Self::parse(&raw).map_err(|e| InviteError(format!("this invite code is not valid ({e})")))
    }

    fn parse(raw: &[u8]) -> Result<Invite, String> {
        let mut reader = Reader { data: raw, pos: 0 };
        let length = reader.take(1)?[0] as usize;
        let username = std::str::from_utf8(reader.take(length)?).map_err(|_| "the name is not text")?.to_owned();
        check_username("username", &username).map_err(|e| e.to_string())?;
        let key = PublicIdentity::from_raw(reader.take(KEY_SIZE)?).map_err(|e| e.to_string())?;
        let host = base32(reader.take(ONION_SIZE)?) + ONION;
        let port = u16::from_be_bytes(reader.array()?);
        let inbox = Relay::new(&host, port, Some(reader.array()?))?;
        let client = reader.array()?;
        let payload = &raw[..reader.pos];
        let signature = reader.array()?;
        if reader.pos != raw.len() {
            return Err("unexpected data at the end".into());
        }
        // before what it says is looked at any further
        key.verify(&signature, &[DOMAIN, payload].concat())
            .map_err(|_| "its signature does not match: it was mistyped, or changed on its way to you. Ask your friend for it again")?;
        inbox.check_inbox()?;
        check_client_key(&client)?;
        Ok(Invite { username, key, inbox, client, signature })
    }
}

fn unarmor(text: &str) -> Result<Vec<u8>, InviteError> {
    let refused = |why: &str| Err(InviteError(why.to_owned()));
    let Some(body) = text.strip_prefix(PREFIX) else {
        return match version(text) {
            Some(older) if older < VERSION => Err(InviteError(format!(
                "this invite code is from an older Chatty, and is not used any more. Ask your friend to install the newest Chatty and \
                 to send you the code it shows: it starts with {PREFIX}"
            ))),
            Some(_) => refused("this invite code is from a newer version of Chatty: update Chatty, then add it"),
            None => Err(InviteError(format!("a Chatty invite code starts with '{PREFIX}'"))),
        };
    };
    match URL_SAFE_NO_PAD.decode(body) {
        // Only the canonical spelling: no padding, spaces, or bits that decoding ignores.
        Ok(raw) if URL_SAFE_NO_PAD.encode(&raw) == body => Ok(raw),
        _ => refused("this is not a complete Chatty invite code; check it was copied exactly"),
    }
}

/// The version of a code: 2 for "chatty2.".
fn version(text: &str) -> Option<u32> {
    let (digits, _) = text.strip_prefix("chatty")?.split_once('.')?;
    let plain = !digits.is_empty() && !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| digits.parse().unwrap_or(u32::MAX))
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], String> {
        let chunk = self.data.get(self.pos..self.pos + size).ok_or("the code is cut short")?;
        self.pos += size;
        Ok(chunk)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    /// X25519's base point: a good key as any.
    const CLIENT: ClientKey = x25519_dalek::X25519_BASEPOINT_BYTES;

    fn inbox() -> Relay {
        Relay::new(HOST, 7878, Some([5; 32])).unwrap()
    }

    fn invite(identity: &Identity) -> Invite {
        Invite::new("alice", identity, inbox(), CLIENT)
    }

    /// A code of `payload`, signed by `identity` under `domain`.
    fn signed(identity: &Identity, domain: &[u8], payload: &[u8]) -> String {
        let signature = identity.sign(&[domain, payload].concat());
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode([payload, &signature].concat()))
    }

    fn refusal(code: &str) -> String {
        Invite::decode(code).expect_err(code).0
    }

    #[test]
    fn a_code_reads_back_as_it_was() {
        let i = invite(&Identity::generate());
        let code = i.encode();
        assert!(code.starts_with("chatty3.") && !code.contains(char::is_whitespace) && !code.contains('='));
        assert_eq!(Invite::decode(&code).unwrap(), i);
        assert_eq!((i.inbox.host.as_str(), i.inbox.port), (HOST, 7878));
        let broken = format!("  {}\n{} \r\n", &code[..20], &code[20..]);
        assert_eq!(Invite::decode(&broken).unwrap(), i, "spaces from copying do not matter");
    }

    #[test]
    fn whatever_is_changed_in_a_code_its_signature_no_longer_matches() {
        let (alice, mallory) = (Identity::generate(), Identity::generate());
        let real = invite(&alice);
        let other_host = crate::tor_auth::base32(&[&[7; 34][..], &[3]].concat()) + ONION;
        let changes: [fn(&mut Invite, String); 5] = [
            |i, host| i.inbox.host = host,
            |i, _| i.inbox.port = 7879,
            |i, _| i.inbox.fingerprint = Some([6; 32]),
            |i, _| i.client = x25519_dalek::x25519([9; 32], CLIENT),
            |i, _| i.username = "alicia".into(),
        ];
        for change in changes {
            let mut forged = real.clone();
            change(&mut forged, other_host.clone());
            assert_ne!(forged, real);
            assert!(refusal(&forged.encode()).contains("signature does not match"));
            // Signed again by whoever changed it, but as alice's: no better.
            forged.signature = mallory.sign(&[DOMAIN, &forged.payload()].concat());
            assert!(refusal(&forged.encode()).contains("signature does not match"));
        }
        // With their own key it is a code, but one with another safety number.
        let mut own = real.clone();
        own.key = *mallory.public();
        own.signature = mallory.sign(&[DOMAIN, &own.payload()].concat());
        assert_ne!(Invite::decode(&own.encode()).unwrap().key.fingerprint(), real.key.fingerprint());
    }

    #[test]
    fn only_a_signature_made_for_a_code_counts() {
        let alice = Identity::generate();
        let payload = invite(&alice).payload();
        assert!(Invite::decode(&signed(&alice, DOMAIN, &payload)).is_ok());
        for domain in [&b""[..], b"chatty/invite/v2", b"chatty/store/v1"] {
            assert!(refusal(&signed(&alice, domain, &payload)).contains("signature does not match"));
        }
    }

    #[test]
    fn every_single_character_typo_is_caught() {
        let code = invite(&Identity::generate()).encode();
        for pos in PREFIX.len()..code.len() {
            for c in ['A', 'b', '9', '-', '_', '!', '='] {
                let mut typo: Vec<char> = code.chars().collect();
                if std::mem::replace(&mut typo[pos], c) != c {
                    refusal(&typo.into_iter().collect::<String>());
                }
            }
        }
        refusal(&code[..code.len() - 1]);
        refusal(&format!("{code}A"));
        refusal(&format!("{code}="));
    }

    #[test]
    fn codes_of_other_versions_say_what_to_do() {
        for older in ["chatty1.", "chatty1.AAAA", "chatty2.AAAA", "chatty2.!"] {
            let why = refusal(older);
            assert!(why.contains("older Chatty") && why.contains("newest Chatty") && why.contains("starts with chatty3."), "{why}");
        }
        for newer in ["chatty4.AAAA", "chatty10.xyz", "chatty99999999999.x"] {
            assert!(refusal(newer).contains("newer version"), "{newer}");
        }
        for other in ["", "hello", "chatty.AAAA", "chatty03.AAAA", "chattyx.AAAA", "chatty3AAAA"] {
            assert!(refusal(other).contains("starts with"), "{other}");
        }
        assert!(refusal("chatty3.").contains("cut short"));
    }

    #[test]
    fn what_makes_no_sense_is_refused_even_when_it_is_signed() {
        let bob = Identity::generate();
        let good = Invite::new("bob", &bob, inbox(), CLIENT).payload();
        let changed = |at: usize, bytes: &[u8]| {
            let mut payload = good.clone();
            payload[at..at + bytes.len()].copy_from_slice(bytes);
            payload
        };
        let (key, onion) = (4, 4 + KEY_SIZE);
        let (port, client) = (onion + ONION_SIZE, onion + ONION_SIZE + 2 + 32);
        assert_eq!(client + 32, good.len());
        for payload in [
            changed(1, b"Bob"),
            changed(1, &[0xff]),
            changed(0, &[0]),
            changed(key, &[0; 32]),
            changed(port - 1, &[2]), // not a version 3 onion name
            changed(port, &[0, 0]),
            changed(client, &[0; 32]), // it would open the inbox to everybody
            good[..good.len() - 1].to_vec(),
            [&good[..], &[0]].concat(),
        ] {
            assert!(refusal(&signed(&bob, DOMAIN, &payload)).contains("not valid"));
        }
    }
}
