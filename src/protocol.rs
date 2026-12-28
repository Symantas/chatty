// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Wire protocol: strict message types and length-prefixed framing.
//!
//! Every frame is `[4-byte big-endian length][UTF-8 JSON object]`. The length is
//! checked against [`MAX_FRAME`] *before* the body is read, so a peer can never
//! make us allocate or wait for an oversized buffer.
//!
//! Messages are an enum whose variants are checked field by field when they
//! are built, encoded and decoded. Anything unexpected - unknown type, missing
//! or extra field, wrong type, out-of-range value, duplicate key - is rejected.

use std::fmt;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use unicode_general_category::{get_general_category, GeneralCategory};

use crate::crypto::{self, Certificate, Confirm, Init, Proof, PublicIdentity, Reply, Stage, Step};
use crate::json::{self, Value};

/// The version of this protocol, sent in `hello`. Chatty 0.2 sent none (version 2), 0.3 to 0.6 sent 3, 0.7 sent 4.
pub const PROTOCOL_VERSION: u64 = 5;
/// What a `hello` without a version speaks.
const OLDEST_VERSION: u64 = 2;
pub const MAX_FRAME: usize = 512 * 1024;
/// Before login only `hello`, `challenge`, `auth`, `welcome` and `error` travel,
/// and none comes near this (an error's 200 characters, all escaped, are under
/// 2.5 KiB). Strangers' frames are refused unread above it, so the work a
/// connection that never logs in can cause stays small.
pub const MAX_LOGIN_FRAME: usize = 4 * 1024;
/// base64 grows data by 4/3, so this fits in a frame. Large enough that a file
/// travels in few messages: each costs a relay round of work, an
/// acknowledgement and a share of the re-key budget.
pub const MAX_CIPHERTEXT: usize = 256 * 1024;
const HEADER: usize = 4;
/// How a relay turns away a visitor whose proof is for another owner, relay or connection.
pub const OTHER_OWNER: &str = "this login does not fit here";
/// How it turns away one whose helper key does not count at the time it has.
pub const OTHER_TIME: &str = "the clocks of the two computers are not the same";

const KNOCK_DOMAIN: &[u8] = b"chatty/login/v5/knock";
const OWNER_DOMAIN: &[u8] = b"chatty/login/v5/owner";
const VISITOR_DOMAIN: &[u8] = b"chatty/login/v5/visitor";
pub const MAX_USERNAME: usize = 32;
pub const MAX_SERVER_NAME: usize = 253;

/// The peer sent something that violates the protocol, or the connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Invalid(String),
    /// The connection ended (closed by the peer, or timed out).
    Closed(String),
}

impl ProtocolError {
    pub fn invalid(text: impl Into<String>) -> Self {
        ProtocolError::Invalid(text.into())
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Invalid(text) | ProtocolError::Closed(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// What a login is tied to, as both sides see it. Whoever stands between them
/// has another TLS connection to each, and so another `binding`: nothing that
/// is signed or proved in one login is of use in another.
///
/// The visitor speaks first, but says only that they know whose inbox they
/// want (`knock`). Then the inbox proves that it is that person's, and only
/// then does the visitor say who they are. So an inbox at a forged address
/// learns nobody's name, and someone who found the address alone does not
/// learn whose it is.
#[derive(Clone, Copy, Debug)]
pub struct Login<'a> {
    /// Whose inbox it is.
    pub owner: &'a PublicIdentity,
    /// The inbox's name: the address that was dialed.
    pub server: &'a str,
    /// From the TLS connection (see `tls::login_binding`).
    pub binding: &'a [u8; 32],
    /// The visitor's, fresh for each login.
    pub nonce: &'a [u8; 32],
}

impl Login<'_> {
    /// Shows that the visitor knows the owner's identity key, which is in every
    /// invite code: a hello without it gets no signature that would tell whose inbox this is.
    pub fn knock(&self) -> [u8; 32] {
        let key = crypto::sha256(&[KNOCK_DOMAIN, self.owner.raw()].concat());
        let mut data = [self.nonce.as_slice(), self.binding].concat();
        crypto::push_prefixed(&mut data, self.server.as_bytes());
        crypto::hmac_sha256(&key, &data)
    }

    /// The bytes that the owner's helper key signs to prove that the inbox is theirs: `by` is its
    /// certificate, and `nonce` is the inbox's.
    pub fn owner_payload(&self, nonce: &[u8; 32], by: &Certificate) -> Vec<u8> {
        self.payload(OWNER_DOMAIN, nonce, by)
    }

    /// The bytes that the visitor's helper key signs, to log in as `username` with the identity `visitor`.
    pub fn visitor_payload(&self, nonce: &[u8; 32], visitor: &PublicIdentity, username: &str, by: &Certificate) -> Vec<u8> {
        let mut out = self.payload(VISITOR_DOMAIN, nonce, by);
        out.extend_from_slice(visitor.raw());
        crypto::push_prefixed(&mut out, username.as_bytes());
        out
    }

    /// Every part has a fixed size, except the name, whose length goes before it:
    /// no two different logins give the same bytes.
    fn payload(&self, domain: &[u8], nonce: &[u8; 32], by: &Certificate) -> Vec<u8> {
        let mut out = [domain, self.binding].concat();
        crypto::push_prefixed(&mut out, self.server.as_bytes());
        out.extend_from_slice(self.nonce);
        out.extend_from_slice(nonce);
        out.extend_from_slice(self.owner.raw());
        out.extend_from_slice(by.as_bytes());
        out
    }
}

// --- text validation ----------------------------------------------------------------

/// Whether a character may be shown: not a control, format, surrogate, private-use,
/// unassigned or separator character (except the plain space). The same rule as
/// Python's `str.isprintable`, which earlier versions used.
///
/// Control and format characters could inject terminal escape sequences, or hide
/// the real text (right-to-left overrides, zero-width characters).
pub fn is_printable_char(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    !matches!(
        get_general_category(c),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::Surrogate
            | GeneralCategory::PrivateUse
            | GeneralCategory::Unassigned
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
            | GeneralCategory::SpaceSeparator
    )
}

pub fn is_printable(text: &str) -> bool {
    shown(text).all(|(_, fine)| fine)
}

/// Each character of `text`, and whether it may be shown where it stands:
/// [`is_printable_char`], and the two joiners where they do their work. These
/// are invisible, so anywhere else they could only hide something.
///
/// * after a letter of a script whose letters join (Persian, Hindi, ...),
///   where they say how it joins the next one;
/// * the zero-width joiner between two emoji, which makes one of them.
pub fn shown(text: &str) -> impl Iterator<Item = (char, bool)> + '_ {
    let mut before = None;
    let mut chars = text.chars().peekable();
    std::iter::from_fn(move || {
        let c = chars.next()?;
        let fine = match c {
            '\u{200c}' | '\u{200d}' if before.is_some_and(in_joining_script) => true,
            '\u{200d}' => before.is_some_and(part_of_emoji) && chars.peek().copied().is_some_and(is_emoji),
            _ => is_printable_char(c),
        };
        before = Some(c);
        Some((c, fine))
    })
}

/// Arabic, Syriac and their neighbours, the scripts of India, Burmese, Khmer, Mongolian: their letters and marks.
fn in_joining_script(c: char) -> bool {
    use GeneralCategory::*;
    matches!(c as u32, 0x0600..=0x0DFF | 0x1000..=0x109F | 0x1780..=0x18AF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFC)
        && matches!(get_general_category(c), OtherLetter | ModifierLetter | NonspacingMark | SpacingMark)
}

fn is_emoji(c: char) -> bool {
    matches!(c as u32, 0x2190..=0x21FF | 0x2300..=0x23FF | 0x2600..=0x27BF | 0x2B00..=0x2BFF | 0x1F000..=0x1FAFF)
}

/// An emoji, or what may follow one before the next: its colour style. (Skin tones are emoji themselves.)
fn part_of_emoji(c: char) -> bool {
    is_emoji(c) || c == '\u{fe0f}'
}

/// Letters and symbols that look like a space: blank Braille, and the Hangul fillers.
pub fn is_blank(c: char) -> bool {
    matches!(c, '\u{2800}' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
}

/// Untrusted text made safe to show: every character that is not printable
/// (escape sequences, line breaks, invisible or right-to-left marks) becomes
/// U+FFFD, and anything after `max_chars` characters becomes "…". For text
/// that was never checked by [`check_text`], such as what a device on the
/// local network sends.
pub fn printable(text: &str, max_chars: usize) -> String {
    let mut out: String = shown(text).take(max_chars).map(|(c, fine)| if fine { c } else { char::REPLACEMENT_CHARACTER }).collect();
    if text.chars().nth(max_chars).is_some() {
        out.push('…');
    }
    out
}

/// Text of 1..=`max_len` characters (Unicode code points), printable, and
/// optionally made only of `allowed` characters.
pub fn check_text(name: &str, value: &str, max_len: usize, allowed: Option<fn(char) -> bool>) -> Result<(), ProtocolError> {
    let len = value.chars().count();
    if len == 0 || len > max_len {
        return Err(ProtocolError::invalid(format!("{name}: expected text of 1..{max_len} characters")));
    }
    if !is_printable(value) {
        return Err(ProtocolError::invalid(format!("{name}: contains control characters")));
    }
    if let Some(allowed) = allowed {
        if !value.chars().all(allowed) {
            return Err(ProtocolError::invalid(format!("{name}: invalid format")));
        }
    }
    Ok(())
}

fn username_char(c: char) -> bool {
    matches!(c, 'a'..='z' | '0'..='9' | '_')
}

fn server_name_char(c: char) -> bool {
    matches!(c, 'a'..='z' | '0'..='9' | '.' | ':' | '-')
}

/// A username (and a group name): 1-32 of a-z, 0-9 and _.
pub fn check_username(name: &str, value: &str) -> Result<(), ProtocolError> {
    check_text(name, value, MAX_USERNAME, Some(username_char))
}

/// A relay's name: a lowercase hostname or IP address.
pub fn check_server_name(name: &str, value: &str) -> Result<(), ProtocolError> {
    check_text(name, value, MAX_SERVER_NAME, Some(server_name_char))
}

pub fn valid_username(value: &str) -> bool {
    check_username("username", value).is_ok()
}

// --- reading strict JSON objects ------------------------------------------------------

/// A JSON object being decoded: every field must be read, and nothing else may be there.
pub struct Fields<'a> {
    members: &'a [(String, Value)],
}

impl<'a> Fields<'a> {
    /// `required` must all be present; `optional` may be left out; nothing else is allowed.
    pub fn new(value: &'a Value, required: &[&str], optional: &[&str]) -> Result<Self, ProtocolError> {
        let members = value.as_object().ok_or_else(|| ProtocolError::invalid("expected a JSON object"))?;
        let present = |name: &&str| members.iter().any(|(k, _)| k == name);
        let known = |key: &str| required.contains(&key) || optional.contains(&key);
        if !required.iter().all(present) || !members.iter().all(|(k, _)| known(k)) {
            return Err(ProtocolError::invalid("unexpected or missing fields"));
        }
        Ok(Fields { members })
    }

    pub fn raw(&self, name: &str) -> Option<&'a Value> {
        self.members.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn present(&self, name: &str) -> Result<&'a Value, ProtocolError> {
        self.raw(name).ok_or_else(|| ProtocolError::invalid(format!("{name}: missing")))
    }

    pub fn text(&self, name: &str, max_len: usize, allowed: Option<fn(char) -> bool>) -> Result<String, ProtocolError> {
        let value = self.present(name)?;
        let text = value.as_str().ok_or_else(|| ProtocolError::invalid(format!("{name}: expected text of 1..{max_len} characters")))?;
        check_text(name, text, max_len, allowed)?;
        Ok(text.to_owned())
    }

    pub fn username(&self, name: &str) -> Result<String, ProtocolError> {
        self.text(name, MAX_USERNAME, Some(username_char))
    }

    pub fn server_name(&self, name: &str) -> Result<String, ProtocolError> {
        self.text(name, MAX_SERVER_NAME, Some(server_name_char))
    }

    pub fn int(&self, name: &str, low: u64, high: u64) -> Result<u64, ProtocolError> {
        int_value(name, self.present(name)?, low, high)
    }

    pub fn blob_exact<const N: usize>(&self, name: &str) -> Result<[u8; N], ProtocolError> {
        let data = blob_value(name, self.present(name)?)?;
        data.as_slice().try_into().map_err(|_| ProtocolError::invalid(format!("{name}: expected exactly {N} bytes")))
    }

    pub fn blob_max(&self, name: &str, max: usize) -> Result<Vec<u8>, ProtocolError> {
        let data = blob_value(name, self.present(name)?)?;
        if data.is_empty() || data.len() > max {
            return Err(ProtocolError::invalid(format!("{name}: expected 1..{max} bytes")));
        }
        Ok(data)
    }

    /// A required field that may be `null`.
    pub fn nullable(&self, name: &str) -> Result<Option<&'a Value>, ProtocolError> {
        match self.present(name)? {
            Value::Null => Ok(None),
            value => Ok(Some(value)),
        }
    }

    /// A field that may be left out, but is never `null`.
    pub fn omittable(&self, name: &str) -> Result<Option<&'a Value>, ProtocolError> {
        match self.raw(name) {
            None => Ok(None),
            Some(Value::Null) => Err(ProtocolError::invalid(format!("{name}: leave the field out instead"))),
            Some(value) => Ok(Some(value)),
        }
    }
}

pub fn int_value(name: &str, value: &Value, low: u64, high: u64) -> Result<u64, ProtocolError> {
    match value {
        Value::Int(n) if *n >= low as i128 && *n <= high as i128 => Ok(*n as u64),
        _ => Err(ProtocolError::invalid(format!("{name}: expected integer in {low}..{high}"))),
    }
}

pub fn text_value(name: &str, value: &Value, max_len: usize, allowed: Option<fn(char) -> bool>) -> Result<String, ProtocolError> {
    let text = value.as_str().ok_or_else(|| ProtocolError::invalid(format!("{name}: expected text of 1..{max_len} characters")))?;
    check_text(name, text, max_len, allowed)?;
    Ok(text.to_owned())
}

pub fn username_value(name: &str, value: &Value) -> Result<String, ProtocolError> {
    text_value(name, value, MAX_USERNAME, Some(username_char))
}

/// Binary data, as canonical base64: exactly one spelling per value.
pub fn blob_value(name: &str, value: &Value) -> Result<Vec<u8>, ProtocolError> {
    let text = value.as_str().ok_or_else(|| ProtocolError::invalid(format!("{name}: expected base64 text")))?;
    let data = B64.decode(text).map_err(|_| ProtocolError::invalid(format!("{name}: invalid base64")))?;
    if B64.encode(&data) != text {
        return Err(ProtocolError::invalid(format!("{name}: non-canonical base64")));
    }
    Ok(data)
}

pub fn blob(data: &[u8]) -> Value {
    Value::str(B64.encode(data))
}

pub fn parse_object(raw: &[u8]) -> Result<Value, ProtocolError> {
    let value = json::parse(raw).map_err(|_| ProtocolError::invalid("malformed JSON"))?;
    if value.as_object().is_none() {
        return Err(ProtocolError::invalid("expected a JSON object"));
    }
    Ok(value)
}

fn proof(fields: &Fields<'_>) -> Result<Proof, ProtocolError> {
    let certificate = Certificate::from_bytes(fields.blob_exact("certificate")?);
    Ok(Proof { certificate, signature: fields.blob_exact("signature")? })
}

// --- messages ----------------------------------------------------------------------

/// Everything that travels between a client and a relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Visitor -> inbox login: Hello, (inbox) Challenge, Auth, (inbox) Welcome; see [`Login`].
    /// It names nobody.
    Hello {
        nonce: [u8; 32],
        /// [`Login::knock`].
        proof: [u8; 32],
    },
    /// The hello of another version of Chatty. Only its version is read, to
    /// say who should upgrade.
    OtherHello {
        version: u64,
    },
    Challenge {
        nonce: [u8; 32],
        server: String,
        /// The inbox owner's, over [`Login::owner_payload`].
        proof: Proof,
    },
    Auth {
        username: String,
        identity: [u8; 32],
        /// The visitor's, over [`Login::visitor_payload`].
        proof: Proof,
    },
    Welcome,
    /// Keep-alive sent by an idle client so the server does not time it out.
    Ping,
    Error {
        reason: String,
    },
    /// Server -> client: a message to `peer` could not be delivered (offline).
    Undeliverable {
        peer: String,
    },
    /// Routed: one of the three signed messages of a handshake (see `crypto::Handshake`).
    Offer {
        peer: String,
        step: Step,
    },
    /// Routed: an end-to-end encrypted chat message.
    Cipher {
        peer: String,
        counter: u64,
        ciphertext: Vec<u8>,
    },
}

impl Message {
    pub fn type_name(&self) -> &'static str {
        match self {
            Message::Hello { .. } | Message::OtherHello { .. } => "hello",
            Message::Challenge { .. } => "challenge",
            Message::Auth { .. } => "auth",
            Message::Welcome => "welcome",
            Message::Ping => "ping",
            Message::Error { .. } => "error",
            Message::Undeliverable { .. } => "undeliverable",
            Message::Offer { .. } => "offer",
            Message::Cipher { .. } => "cipher",
        }
    }

    /// A message between two users that the server forwards without reading.
    ///
    /// `peer` is the *recipient* when a client sends it and is rewritten to the
    /// authenticated *sender* by the server on delivery.
    pub fn routed_peer(&self) -> Option<&str> {
        match self {
            Message::Offer { peer, .. } | Message::Cipher { peer, .. } => Some(peer),
            _ => None,
        }
    }

    /// The same routed message, with `peer` replaced.
    pub fn with_peer(&self, new_peer: &str) -> Option<Message> {
        let mut copy = self.clone();
        match &mut copy {
            Message::Offer { peer, .. } | Message::Cipher { peer, .. } => *peer = new_peer.to_owned(),
            _ => return None,
        }
        Some(copy)
    }

    /// Check every field, as decoding does: an invalid message is never sent.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Message::OtherHello { version } if *version == PROTOCOL_VERSION || !(1..=u32::MAX as u64).contains(version) => {
                Err(ProtocolError::invalid("version: expected another one"))
            }
            Message::Auth { username, .. } => check_username("username", username),
            Message::Challenge { server, .. } => check_server_name("server", server),
            Message::Error { reason } => check_text("reason", reason, 200, None),
            Message::Undeliverable { peer } => check_username("peer", peer),
            Message::Offer { peer, .. } => check_username("peer", peer),
            Message::Cipher { peer, ciphertext, .. } => {
                check_username("peer", peer)?;
                if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT {
                    return Err(ProtocolError::invalid(format!("ciphertext: expected 1..{MAX_CIPHERTEXT} bytes")));
                }
                Ok(())
            }
            Message::Hello { .. } | Message::OtherHello { .. } | Message::Welcome | Message::Ping => Ok(()),
        }
    }

    pub fn to_value(&self) -> Value {
        let mut members = vec![("type".to_owned(), Value::str(self.type_name()))];
        let mut add = |k: &str, v: Value| members.push((k.to_owned(), v));
        match self {
            Message::Hello { nonce, proof } => {
                add("version", Value::int(PROTOCOL_VERSION));
                add("nonce", blob(nonce));
                add("proof", blob(proof));
            }
            Message::OtherHello { version } => add("version", Value::int(*version)),
            Message::Challenge { nonce, server, proof } => {
                add("nonce", blob(nonce));
                add("server", Value::str(server));
                add("certificate", blob(proof.certificate.as_bytes()));
                add("signature", blob(&proof.signature));
            }
            Message::Auth { username, identity, proof } => {
                add("username", Value::str(username));
                add("identity", blob(identity));
                add("certificate", blob(proof.certificate.as_bytes()));
                add("signature", blob(&proof.signature));
            }
            Message::Welcome | Message::Ping => {}
            Message::Error { reason } => add("reason", Value::str(reason)),
            Message::Undeliverable { peer } => add("peer", Value::str(peer)),
            Message::Offer { peer, step } => {
                add("peer", Value::str(peer));
                add("stage", Value::str(step.stage().name()));
                match step {
                    Step::Init(init) => {
                        add("ephemeral", blob(&init.ephemeral));
                        add("kem_key", blob(init.kem_key.as_slice()));
                    }
                    Step::Reply(reply) => {
                        add("ephemeral", blob(&reply.ephemeral));
                        add("kem_ciphertext", blob(reply.kem_ciphertext.as_slice()));
                        add("answers", blob(&reply.answers));
                    }
                    Step::Confirm(confirm) => {
                        add("init", blob(&confirm.init));
                        add("answers", blob(&confirm.answers));
                    }
                }
                let proof = step.proof();
                add("certificate", blob(proof.certificate.as_bytes()));
                add("signature", blob(&proof.signature));
            }
            Message::Cipher { peer, counter, ciphertext } => {
                add("peer", Value::str(peer));
                add("counter", Value::int(*counter));
                add("ciphertext", blob(ciphertext));
            }
        }
        Value::Object(members)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let text = json::dumps(&self.to_value(), false).map_err(|e| ProtocolError::invalid(e.0))?;
        Ok(text.into_bytes())
    }

    pub fn decode(raw: &[u8]) -> Result<Message, ProtocolError> {
        let value = parse_object(raw)?;
        let members = value.as_object().expect("checked by parse_object");
        let kind = match value.get("type") {
            Some(Value::Str(kind)) => kind.clone(),
            _ => return Err(ProtocolError::invalid("unknown message type")),
        };
        let rest = Value::Object(members.iter().filter(|(k, _)| k != "type").cloned().collect());
        let fields = |required: &[&str]| Fields::new(&rest, required, &[]);
        let message = match kind.as_str() {
            "hello" => {
                let version = match rest.get("version") {
                    None => OLDEST_VERSION,
                    Some(version) => int_value("version", version, 1, u32::MAX as u64)?,
                };
                if version == PROTOCOL_VERSION {
                    let f = fields(&["version", "nonce", "proof"])?;
                    Message::Hello { nonce: f.blob_exact("nonce")?, proof: f.blob_exact("proof")? }
                } else {
                    // Its other fields are that version's own, and nothing is done with them.
                    Message::OtherHello { version }
                }
            }
            "challenge" => {
                let f = fields(&["nonce", "server", "certificate", "signature"])?;
                Message::Challenge { nonce: f.blob_exact("nonce")?, server: f.server_name("server")?, proof: proof(&f)? }
            }
            "auth" => {
                let f = fields(&["username", "identity", "certificate", "signature"])?;
                Message::Auth { username: f.username("username")?, identity: f.blob_exact("identity")?, proof: proof(&f)? }
            }
            "welcome" => {
                fields(&[])?;
                Message::Welcome
            }
            "ping" => {
                fields(&[])?;
                Message::Ping
            }
            "error" => Message::Error { reason: fields(&["reason"])?.text("reason", 200, None)? },
            "undeliverable" => Message::Undeliverable { peer: fields(&["peer"])?.username("peer")? },
            "offer" => {
                let stage = rest.get("stage").and_then(Value::as_str).and_then(Stage::from_name);
                let stage = stage.ok_or_else(|| ProtocolError::invalid("stage: expected init, reply or confirm"))?;
                let (f, step) = match stage {
                    Stage::Init => {
                        let f = fields(&["peer", "stage", "ephemeral", "kem_key", "certificate", "signature"])?;
                        let init =
                            Init { ephemeral: f.blob_exact("ephemeral")?, kem_key: Box::new(f.blob_exact("kem_key")?), proof: proof(&f)? };
                        (f, Step::Init(init))
                    }
                    Stage::Reply => {
                        let f = fields(&["peer", "stage", "ephemeral", "kem_ciphertext", "answers", "certificate", "signature"])?;
                        let reply = Reply {
                            ephemeral: f.blob_exact("ephemeral")?,
                            kem_ciphertext: Box::new(f.blob_exact("kem_ciphertext")?),
                            answers: f.blob_exact("answers")?,
                            proof: proof(&f)?,
                        };
                        (f, Step::Reply(reply))
                    }
                    Stage::Confirm => {
                        let f = fields(&["peer", "stage", "init", "answers", "certificate", "signature"])?;
                        let confirm = Confirm { init: f.blob_exact("init")?, answers: f.blob_exact("answers")?, proof: proof(&f)? };
                        (f, Step::Confirm(confirm))
                    }
                };
                Message::Offer { peer: f.username("peer")?, step }
            }
            "cipher" => {
                let f = fields(&["peer", "counter", "ciphertext"])?;
                Message::Cipher {
                    peer: f.username("peer")?,
                    counter: f.int("counter", 0, u64::MAX)?,
                    ciphertext: f.blob_max("ciphertext", MAX_CIPHERTEXT)?,
                }
            }
            _ => return Err(ProtocolError::invalid("unknown message type")),
        };
        Ok(message)
    }
}

// --- framing --------------------------------------------------------------------------

/// What a connection runs over, both ways.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Receives whole, validated messages. After any error the stream may be out of sync: close it.
pub struct FrameReader<R> {
    reader: R,
    pub read_timeout: Option<Duration>,
    /// The largest frame accepted: [`MAX_FRAME`], or less while logging in.
    pub max_frame: usize,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R, read_timeout: Option<Duration>) -> Self {
        FrameReader { reader, read_timeout, max_frame: MAX_FRAME }
    }

    pub async fn receive(&mut self) -> Result<Message, ProtocolError> {
        match self.read_timeout {
            Some(limit) => match tokio::time::timeout(limit, self.receive_frame()).await {
                Ok(result) => result,
                Err(_) => Err(ProtocolError::Closed("read timed out".into())),
            },
            None => self.receive_frame().await,
        }
    }

    /// Read and discard what the peer still sends, until it closes too, for at
    /// most `limit` and `max_bytes`. Closing a socket with unread data makes
    /// the system reset the connection (Windows always does), and a reset can
    /// discard what was sent last, such as the error saying why: draining first
    /// lets it arrive.
    pub async fn drain(&mut self, limit: Duration, max_bytes: usize) {
        let mut buffer = [0u8; 8192];
        let mut left = max_bytes;
        let _ = tokio::time::timeout(limit, async {
            while left > 0 {
                match self.reader.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => left = left.saturating_sub(n),
                }
            }
        })
        .await;
    }

    async fn receive_frame(&mut self) -> Result<Message, ProtocolError> {
        let closed = |_| ProtocolError::Closed("connection closed".into());
        let mut header = [0u8; HEADER];
        self.reader.read_exact(&mut header).await.map_err(closed)?;
        let length = u32::from_be_bytes(header) as usize;
        if length == 0 || length > self.max_frame.min(MAX_FRAME) {
            return Err(ProtocolError::invalid("invalid frame length"));
        }
        let mut body = vec![0u8; length];
        self.reader.read_exact(&mut body).await.map_err(closed)?;
        Message::decode(&body)
    }
}

/// Sends whole, validated messages.
pub struct FrameWriter<W> {
    writer: W,
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    pub fn new(writer: W) -> Self {
        FrameWriter { writer }
    }

    pub async fn send(&mut self, message: &Message) -> Result<(), ProtocolError> {
        let frame = frame(message)?;
        self.send_frame(&frame).await
    }

    /// Send a frame made by [`frame`].
    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        let closed = |e: std::io::Error| ProtocolError::Closed(format!("connection closed ({e})"));
        self.writer.write_all(frame).await.map_err(closed)?;
        self.writer.flush().await.map_err(closed)
    }

    pub async fn close(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(1), self.writer.shutdown()).await;
    }
}

/// A message as it goes on the wire: length, then body.
pub fn frame(message: &Message) -> Result<Vec<u8>, ProtocolError> {
    let body = message.encode()?;
    if body.len() > MAX_FRAME {
        return Err(ProtocolError::invalid("message too large"));
    }
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::crypto::{CERTIFICATE_SIZE, KEM_CIPHERTEXT_SIZE, KEM_KEY_SIZE};

    fn proof(byte: u8) -> Proof {
        Proof { certificate: Certificate::from_bytes([byte; CERTIFICATE_SIZE]), signature: [byte; 64] }
    }

    fn offer(step: Step) -> Message {
        Message::Offer { peer: "bob".into(), step }
    }

    fn all_messages() -> Vec<Message> {
        vec![
            Message::Hello { nonce: [1; 32], proof: [8; 32] },
            Message::OtherHello { version: 3 },
            Message::Challenge { nonce: [2; 32], server: "relay.example.org".into(), proof: proof(7) },
            Message::Auth { username: "alice".into(), identity: [1; 32], proof: proof(3) },
            Message::Welcome,
            Message::Ping,
            Message::Error { reason: "nope".into() },
            Message::Undeliverable { peer: "bob".into() },
            offer(Step::Init(Init { ephemeral: [4; 32], kem_key: Box::new([9; KEM_KEY_SIZE]), proof: proof(5) })),
            offer(Step::Reply(Reply {
                ephemeral: [4; 32],
                kem_ciphertext: Box::new([9; KEM_CIPHERTEXT_SIZE]),
                answers: [6; 32],
                proof: proof(5),
            })),
            offer(Step::Confirm(Confirm { init: [4; 32], answers: [6; 32], proof: proof(5) })),
            Message::Cipher { peer: "bob".into(), counter: u64::MAX, ciphertext: vec![6; 100] },
        ]
    }

    #[test]
    fn roundtrip_every_message_type() {
        for message in all_messages() {
            assert_eq!(Message::decode(&message.encode().unwrap()).unwrap(), message);
        }
    }

    #[test]
    fn of_the_hello_of_another_version_only_the_version_counts() {
        let key = B64.encode([0u8; 32]);
        let of = |version: &str| format!(r#"{{"type":"hello","username":"alice","identity":"{key}"{version}}}"#);
        for (raw, version) in [(of(""), 2), (of(r#","version":4"#), 4), (r#"{"type":"hello","version":6,"new":[1]}"#.into(), 6)] {
            assert_eq!(Message::decode(raw.as_bytes()).unwrap(), Message::OtherHello { version });
        }
        // This version's hello names nobody: one that does is refused, not read as an older one.
        assert!(Message::decode(of(r#","version":5"#).as_bytes()).is_err());
        let named = format!(r#"{{"type":"hello","version":5,"nonce":"{key}","proof":"{key}","username":"alice"}}"#);
        assert!(Message::decode(named.as_bytes()).is_err());
        for bad in ["0", "-1", "\"3\"", "null", "4294967296"] {
            assert!(Message::decode(of(&format!(r#","version":{bad}"#)).as_bytes()).is_err(), "{bad}");
        }
        assert!(Message::OtherHello { version: PROTOCOL_VERSION }.encode().is_err());
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let bad: &[&[u8]] = &[
            b"not json",
            b"[]",
            b"{}",
            br#"{"type":"nope"}"#,
            br#"{"type":1}"#,
            br#"{"type":"welcome","extra":1}"#,
            br#"{"type":"ping","type":"ping"}"#,
            br#"{"type":"error"}"#,
            br#"{"type":"error","reason":"x","reason":"y"}"#,
            br#"{"type":"cipher","peer":"bob","counter":-1,"ciphertext":"AA=="}"#,
            br#"{"type":"cipher","peer":"bob","counter":1.0,"ciphertext":"AA=="}"#,
            br#"{"type":"cipher","peer":"bob","counter":true,"ciphertext":"AA=="}"#,
            br#"{"type":"cipher","peer":"bob","counter":18446744073709551616,"ciphertext":"AA=="}"#,
            br#"{"type":"cipher","peer":"bob","counter":1,"ciphertext":""}"#,
            br#"{"type":"cipher","peer":"bob","counter":1,"ciphertext":"AB=="}"#,
            br#"{"type":"cipher","peer":"bob","counter":1,"ciphertext":"AA"}"#,
            br#"{"type":"cipher","peer":"Bob","counter":1,"ciphertext":"AA=="}"#,
            br#"{"type":"offer","peer":"bob","stage":"init","ephemeral":"AA==","kem_key":"AA==","certificate":"AA==","signature":"AA=="}"#,
            br#"{"type":"hello","version":5}"#,
        ];
        for raw in bad {
            assert!(Message::decode(raw).is_err(), "{}", String::from_utf8_lossy(raw));
        }
        let mut offer = all_messages()[8].to_value();
        if let Value::Object(members) = &mut offer {
            members[2].1 = Value::int(1); // stage: not text
        }
        assert!(Message::decode(json::dumps(&offer, false).unwrap().as_bytes()).is_err());
    }

    #[test]
    fn a_handshake_message_has_exactly_the_fields_of_its_stage() {
        for message in all_messages().into_iter().filter(|m| matches!(m, Message::Offer { .. })) {
            let Value::Object(members) = message.to_value() else { panic!() };
            let decode = |members: Vec<(String, Value)>| Message::decode(json::dumps(&Value::Object(members), false).unwrap().as_bytes());
            assert_eq!(decode(members.clone()).unwrap(), message);
            for at in 0..members.len() {
                let mut without = members.clone();
                let (name, value) = without.remove(at);
                assert!(decode(without).is_err(), "without {name}");
                let mut changed = members.clone();
                changed[at].1 = Value::Null;
                assert!(decode(changed).is_err(), "{name} is null");
                if let Ok(data) = blob_value(&name, &value) {
                    if data.len() >= 32 {
                        for other in [&data[1..], &[data.as_slice(), &[0]].concat()] {
                            let mut changed = members.clone();
                            changed[at].1 = blob(other);
                            assert!(decode(changed).is_err(), "{name} of another size");
                        }
                    }
                }
            }
            for extra in ["ephemeral", "kem_key", "kem_ciphertext", "answers", "init", "version"] {
                if !members.iter().any(|(name, _)| name == extra) {
                    let mut more = members.clone();
                    more.push((extra.to_owned(), blob(&[4; 32])));
                    assert!(decode(more).is_err(), "{extra} too");
                }
            }
            for stage in ["init", "reply", "confirm", "Init", "hello"] {
                if Value::str(stage) != members[2].1 {
                    let mut other = members.clone();
                    other[2].1 = Value::str(stage);
                    assert!(decode(other).is_err(), "as {stage}");
                }
            }
        }
    }

    #[test]
    fn text_rejects_control_and_invisible_characters() {
        for bad in ["a\x1b[31m", "a\nb", "\u{202e}abc", "a\u{200b}b", "\u{7f}", "a\u{2028}b", "a\u{a0}b"] {
            assert!(Message::Error { reason: bad.into() }.encode().is_err(), "{bad:?}");
        }
        assert!(Message::Error { reason: "ünïcödé 😀 ok".into() }.encode().is_ok());
        // Joiners, only where they do their work: a family, a woman at a laptop, a rainbow flag, Persian, Hindi.
        for good in ["👨\u{200d}👩\u{200d}👧", "👩🏽\u{200d}💻", "🏳\u{fe0f}\u{200d}🌈", "می\u{200c}خواهم", "क्\u{200d}ष"]
        {
            assert!(is_printable(good), "{good:?}");
            assert_eq!(printable(good, 50), good);
        }
        let bad = [
            "a\u{200d}b",
            "\u{200d}a",
            "😀\u{200d}",
            "😀\u{200d}a",
            "😀\u{200c}😀",
            "م\u{200c}\u{200c}م",
            "a\u{200c}",
            "1\u{fe0f}\u{200d}1",
        ];
        for bad in bad {
            assert!(!is_printable(bad), "{bad:?}");
        }
        assert!(Message::Error { reason: "x".repeat(201) }.encode().is_err());
        assert!(Message::Error { reason: "x".repeat(200) }.encode().is_ok());
    }

    #[test]
    fn server_names_are_hostnames_or_addresses() {
        for good in ["relay.example.org", "127.0.0.1", "::1", "a-b"] {
            assert!(check_server_name("s", good).is_ok());
        }
        for bad in ["Relay.org", "relay org", "relay/x", ""] {
            assert!(check_server_name("s", bad).is_err());
        }
    }

    /// Whatever differs between two logins, nothing proved in one passes in the other.
    #[test]
    fn a_login_is_tied_to_all_of_it() {
        let keys = [1u8, 2].map(|_| *crypto::Identity::generate().public());
        let login = Login { owner: &keys[0], server: "ab", binding: &[1; 32], nonce: &[2; 32] };
        let others = [
            Login { owner: &keys[1], ..login },
            Login { server: "abc", ..login },
            Login { binding: &[9; 32], ..login },
            Login { nonce: &[9; 32], ..login },
        ];
        let (theirs, visitor) = ([3; 32], &keys[1]);
        let by = proof(1).certificate;
        let signed = login.visitor_payload(&theirs, visitor, "alice", &by);
        for other in others {
            assert_ne!(other.knock(), login.knock());
            assert_ne!(other.visitor_payload(&theirs, visitor, "alice", &by), signed);
        }
        for other in &others {
            assert_ne!(other.owner_payload(&theirs, &by), login.owner_payload(&theirs, &by));
        }
        assert_ne!(login.owner_payload(&[9; 32], &by), login.owner_payload(&theirs, &by));
        assert_ne!(login.visitor_payload(&[9; 32], visitor, "alice", &by), signed);
        assert_ne!(login.visitor_payload(&theirs, &keys[0], "alice", &by), signed);
        assert_ne!(login.visitor_payload(&theirs, visitor, "alicia", &by), signed);
        assert_ne!(login.visitor_payload(&theirs, visitor, "alice", &proof(2).certificate), signed);
        assert_ne!(login.owner_payload(&theirs, &proof(2).certificate), login.owner_payload(&theirs, &by));
        assert!(!signed.starts_with(&login.owner_payload(&theirs, &by)));
    }

    #[tokio::test]
    async fn framing_send_receive_and_limits() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut writer = FrameWriter::new(a);
        let mut reader = FrameReader::new(b, None);
        writer.send(&Message::Ping).await.unwrap();
        assert_eq!(reader.receive().await.unwrap(), Message::Ping);
        // A frame that claims too much is refused before its body is read.
        writer.send_frame(&((MAX_FRAME as u32 + 1).to_be_bytes())).await.unwrap();
        assert_eq!(reader.receive().await, Err(ProtocolError::invalid("invalid frame length")));
        drop(writer);
        assert!(matches!(reader.receive().await, Err(ProtocolError::Closed(_))));
        let (_a, b) = tokio::io::duplex(64);
        let mut slow = FrameReader::new(b, Some(Duration::from_millis(50)));
        assert!(matches!(slow.receive().await, Err(ProtocolError::Closed(_))));
        let huge = Message::Error { reason: "x".into() };
        assert!(frame(&huge).is_ok());
    }

    #[tokio::test]
    async fn every_login_message_fits_the_login_limit() {
        let longest = [
            Message::Hello { nonce: [0xff; 32], proof: [0xff; 32] },
            Message::Challenge { nonce: [0xff; 32], server: "z".repeat(MAX_SERVER_NAME), proof: proof(0xff) },
            Message::Auth { username: "z".repeat(MAX_USERNAME), identity: [0xff; 32], proof: proof(0xff) },
            Message::Welcome,
            Message::Error { reason: "\u{1f600}".repeat(200) }, // each one escaped as 12 bytes
        ];
        for message in longest {
            assert!(frame(&message).unwrap().len() - HEADER <= MAX_LOGIN_FRAME, "{}", message.type_name());
        }
        // A bigger frame is refused before its body is read.
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut writer = FrameWriter::new(a);
        let mut reader = FrameReader::new(b, None);
        reader.max_frame = MAX_LOGIN_FRAME;
        writer.send(&Message::Cipher { peer: "bob".into(), counter: 0, ciphertext: vec![0; 4000] }).await.unwrap();
        assert_eq!(reader.receive().await, Err(ProtocolError::invalid("invalid frame length")));
    }
}
