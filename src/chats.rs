// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Conversations, and the (encrypted) body of a chat message.

use std::fmt;

use crate::crypto::{random_bytes, TAG_SIZE};
use crate::files::FilePart;
use crate::group_check::{Item, MAX_ITEMS};
use crate::json::{self, Value};
use crate::protocol::{
    blob, blob_value, check_text, check_username, int_value, parse_object, text_value, username_value, Fields, ProtocolError,
    MAX_CIPHERTEXT,
};

pub const MAX_TEXT: usize = 2000;

/// Plaintext sizes after padding. The last one fills a whole ciphertext, which
/// is enough for `MAX_TEXT` characters even when every one is JSON-escaped.
pub const PADDED_SIZES: [usize; 5] = [256, 1024, 4096, 16384, MAX_CIPHERTEXT - TAG_SIZE];
const MARKER: u8 = 0x80;
/// Between a body's JSON and a file part's data.
const DATA_SEPARATOR: u8 = 0;

/// Pad to the smallest size in [`PADDED_SIZES`] (ISO/IEC 7816-4: 0x80, then zeros).
///
/// Without this the relay would learn the length of every message, and so
/// tell a quick "ok" from a long story.
pub fn pad(data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let size = PADDED_SIZES.iter().copied().find(|&s| s > data.len()).ok_or_else(|| ProtocolError::invalid("too large to pad"))?;
    pad_to(data, size)
}

/// Strictly undo [`pad`]: each message has exactly one valid padding.
pub fn unpad(padded: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let data = strip_padding(padded)?;
    // A fresh padding must give the same bytes: this also refuses a needlessly large bucket.
    if pad(data)? != padded {
        return Err(ProtocolError::invalid("invalid padding"));
    }
    Ok(data.to_vec())
}

/// The data before a valid padding, of any of the [`PADDED_SIZES`].
fn strip_padding(padded: &[u8]) -> Result<&[u8], ProtocolError> {
    let invalid = || ProtocolError::invalid("invalid padding");
    if !PADDED_SIZES.contains(&padded.len()) {
        return Err(invalid());
    }
    let end = padded.iter().rposition(|&b| b != 0).ok_or_else(invalid)?;
    if padded[end] != MARKER {
        return Err(invalid());
    }
    Ok(&padded[..end])
}

/// A body as it is encrypted: encoded and padded.
///
/// A file part always fills the largest size, the last one too, so the
/// relay learns a file's size only to within a part (252 KiB), not from
/// how much the last part holds. Anything else gets the smallest size it fits.
pub fn seal_body(body: &ChatBody) -> Result<Vec<u8>, ProtocolError> {
    let data = body.encode()?;
    if body.kind == Kind::File {
        return pad_to(&data, LARGEST);
    }
    pad(&data)
}

/// Strictly undo [`seal_body`]: each body has exactly one valid sealing.
pub fn open_body(padded: &[u8]) -> Result<ChatBody, ProtocolError> {
    let body = ChatBody::decode(strip_padding(padded)?)?;
    if seal_body(&body)? != padded {
        return Err(ProtocolError::invalid("invalid padding"));
    }
    Ok(body)
}

const LARGEST: usize = PADDED_SIZES[PADDED_SIZES.len() - 1];

fn pad_to(data: &[u8], size: usize) -> Result<Vec<u8>, ProtocolError> {
    if data.len() >= size {
        return Err(ProtocolError::invalid("too large to pad"));
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(data);
    out.push(MARKER);
    out.resize(size, 0);
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Shown to the user.
    Text,
    /// Only accounting.
    Ack,
    /// One part of a file.
    File,
    /// What we got in a group, for its other members to compare (see `group_check`).
    Check,
    /// A file is not saved, whose id it has: no more parts of it are wanted. It never says why.
    Stop,
}

/// Names a group message: random, and the same in every member's copy.
pub type MessageId = [u8; 16];

pub fn new_id() -> MessageId {
    random_bytes()
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Ack => "ack",
            Kind::File => "file",
            Kind::Check => "check",
            Kind::Stop => "stop",
        }
    }
}

/// What is inside each encrypted message. The relay never sees this.
///
/// The group name travels inside the ciphertext, so the relay cannot even
/// learn which groups exist. Text is validated like every protocol field, so a
/// friend cannot inject terminal escape sequences into your screen.
///
/// The delivery accounting is encrypted too, and padded like everything else,
/// so the relay cannot tell an acknowledgement from a chat message:
///
/// * `acked`: the highest counter received from the peer in this session
///   with nothing missing before it; None until something arrived.
/// * `prev_sent`: only in the first message of a session that replaced an
///   earlier one: how many messages the sender sent in that earlier session.
///
/// `id` is in each group text, and in the last part of a file for a group. In a [`Kind::Stop`] it is that of the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatBody {
    pub text: Option<String>,
    pub group: Option<String>,
    pub kind: Kind,
    pub acked: Option<u64>,
    pub prev_sent: Option<u64>,
    pub file: Option<FilePart>,
    pub id: Option<MessageId>,
    pub checks: Vec<Item>,
}

impl ChatBody {
    pub fn text(text: &str, group: Option<&str>) -> Result<ChatBody, ProtocolError> {
        Self::checked(ChatBody {
            text: Some(text.to_owned()),
            group: group.map(str::to_owned),
            kind: Kind::Text,
            id: group.map(|_| new_id()),
            ..ChatBody::ack()
        })
    }

    pub fn ack() -> ChatBody {
        ChatBody { text: None, group: None, kind: Kind::Ack, acked: None, prev_sent: None, file: None, id: None, checks: Vec::new() }
    }

    pub fn file(part: FilePart, group: Option<&str>) -> Result<ChatBody, ProtocolError> {
        Self::checked(ChatBody {
            group: group.map(str::to_owned),
            kind: Kind::File,
            id: group.filter(|_| part.last()).map(|_| new_id()),
            file: Some(part),
            ..ChatBody::ack()
        })
    }

    pub fn check(group: &str, items: Vec<Item>) -> Result<ChatBody, ProtocolError> {
        Self::checked(ChatBody { group: Some(group.to_owned()), kind: Kind::Check, checks: items, ..ChatBody::ack() })
    }

    /// The file `transfer` is not wanted.
    pub fn stop(transfer: [u8; 16]) -> ChatBody {
        ChatBody { kind: Kind::Stop, id: Some(transfer), ..ChatBody::ack() }
    }

    /// With this id, if it has one: for a message whose copies are made one by one.
    pub fn with_id(mut self, id: MessageId) -> ChatBody {
        self.id = self.id.map(|_| id);
        self
    }

    /// Only for the delivery itself, for a file or for `group_check`, nothing the user sent:
    /// it is neither confirmed on its own nor missed.
    pub fn is_automatic(&self) -> bool {
        matches!(self.kind, Kind::Ack | Kind::Check | Kind::Stop)
    }

    fn checked(body: ChatBody) -> Result<ChatBody, ProtocolError> {
        body.validate()?;
        Ok(body)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if let Some(text) = &self.text {
            check_text("text", text, MAX_TEXT, None)?;
        }
        if let Some(group) = &self.group {
            check_username("group", group)?;
        }
        if let Some(file) = &self.file {
            file.validate()?;
        }
        if (self.kind == Kind::Text) != self.text.is_some() {
            return Err(ProtocolError::invalid("text messages, and only they, carry text"));
        }
        if (self.kind == Kind::File) != self.file.is_some() {
            return Err(ProtocolError::invalid("file messages, and only they, carry a file"));
        }
        if matches!(self.kind, Kind::Ack | Kind::Stop) && self.group.is_some() {
            return Err(ProtocolError::invalid("an ack or a stop belongs to no conversation"));
        }
        let whole = self.kind == Kind::Text || self.file.as_ref().is_some_and(FilePart::last);
        if self.id.is_some() != (whole && self.group.is_some() || self.kind == Kind::Stop) {
            return Err(ProtocolError::invalid("group texts, a file's last part and a stop, and only they, have an id"));
        }
        if self.kind == Kind::Check && self.group.is_none() {
            return Err(ProtocolError::invalid("a check is about a group"));
        }
        if (self.kind == Kind::Check) == self.checks.is_empty() || self.checks.len() > MAX_ITEMS {
            return Err(ProtocolError::invalid("a check, and only it, says what arrived"));
        }
        Ok(())
    }

    pub fn to_value(&self) -> Value {
        let opt = |v: &Option<String>| v.as_ref().map(Value::str).unwrap_or(Value::Null);
        let num = |v: Option<u64>| v.map(Value::int).unwrap_or(Value::Null);
        let mut members = vec![
            ("text".to_owned(), opt(&self.text)),
            ("group".to_owned(), opt(&self.group)),
            ("kind".to_owned(), Value::str(self.kind.name())),
            ("acked".to_owned(), num(self.acked)),
            ("prev_sent".to_owned(), num(self.prev_sent)),
        ];
        if let Some(file) = &self.file {
            members.push(("file".to_owned(), file.to_value())); // left out when absent, as the next ones
        }
        if let Some(id) = &self.id {
            members.push(("id".to_owned(), blob(id)));
        }
        if !self.checks.is_empty() {
            members.push(("checks".to_owned(), blob(&Item::encode_all(&self.checks))));
        }
        Value::Object(members)
    }

    /// The JSON fields; a file part's data follows them raw, after a zero
    /// byte (which JSON text never contains), so it is not inflated by base64.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let mut out = json::dumps(&self.to_value(), false).map_err(|e| ProtocolError::invalid(e.0))?.into_bytes();
        if let Some(file) = &self.file {
            out.reserve_exact(1 + file.data.len());
            out.push(DATA_SEPARATOR);
            out.extend_from_slice(&file.data);
        }
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<ChatBody, ProtocolError> {
        let (raw, data) = match raw.iter().position(|&b| b == DATA_SEPARATOR) {
            Some(at) => (&raw[..at], Some(&raw[at + 1..])),
            None => (raw, None),
        };
        let value = parse_object(raw)?;
        let f = Fields::new(&value, &["text", "group", "kind", "acked", "prev_sent"], &["file", "id", "checks"])?;
        let kind = match f.text("kind", 5, None)?.as_str() {
            "text" => Kind::Text,
            "ack" => Kind::Ack,
            "file" => Kind::File,
            "check" => Kind::Check,
            "stop" => Kind::Stop,
            _ => return Err(ProtocolError::invalid("kind: invalid format")),
        };
        let body = ChatBody {
            text: f.nullable("text")?.map(|v| text_value("text", v, MAX_TEXT, None)).transpose()?,
            group: f.nullable("group")?.map(|v| username_value("group", v)).transpose()?,
            kind,
            acked: f.nullable("acked")?.map(|v| int_value("acked", v, 0, u64::MAX)).transpose()?,
            prev_sent: f.nullable("prev_sent")?.map(|v| int_value("prev_sent", v, 0, u64::MAX)).transpose()?,
            file: match (f.omittable("file")?, data) {
                (Some(file), Some(data)) => Some(FilePart::from_value(file, data)?),
                (None, None) => None,
                _ => return Err(ProtocolError::invalid("file data, and only it, follows the fields")),
            },
            id: f.omittable("id")?.map(|_| f.blob_exact("id")).transpose()?,
            checks: match f.omittable("checks")? {
                Some(items) => Item::decode_all(&blob_value("checks", items)?)?,
                None => Vec::new(),
            },
        };
        body.validate()?;
        Ok(body)
    }
}

/// Something you can send a message to. The client only needs `recipients`
/// and `group`, so direct and group chats are handled identically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Conversation {
    Direct(String),
    /// A group is fan-out over pairwise sessions: there is no shared group key
    /// that could leak, and each member verifies each sender individually.
    Group {
        name: String,
        members: Vec<String>,
    },
}

impl Conversation {
    pub fn group_chat(name: &str, members: Vec<String>) -> Result<Conversation, String> {
        if members.is_empty() {
            return Err("a group needs at least one member".into());
        }
        Ok(Conversation::Group { name: name.to_owned(), members })
    }

    pub fn name(&self) -> &str {
        match self {
            Conversation::Direct(name) | Conversation::Group { name, .. } => name,
        }
    }

    /// Usernames that should each receive their own encrypted copy.
    pub fn recipients(&self) -> Vec<String> {
        match self {
            Conversation::Direct(name) => vec![name.clone()],
            Conversation::Group { members, .. } => members.clone(),
        }
    }

    /// Group label carried inside the message, or None for a direct chat.
    pub fn group(&self) -> Option<&str> {
        match self {
            Conversation::Direct(_) => None,
            Conversation::Group { name, .. } => Some(name),
        }
    }
}

impl fmt::Display for Conversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_accounting() {
        let body = ChatBody::text("hi 😀", Some("friends")).unwrap();
        assert_eq!(ChatBody::decode(&body.encode().unwrap()).unwrap(), body);
        let mut ack = ChatBody::ack();
        ack.acked = Some(5);
        ack.prev_sent = Some(u64::MAX);
        assert_eq!(ChatBody::decode(&ack.encode().unwrap()).unwrap(), ack);
        assert_eq!(
            String::from_utf8(ChatBody::ack().encode().unwrap()).unwrap(),
            r#"{"text":null,"group":null,"kind":"ack","acked":null,"prev_sent":null}"#
        );
    }

    #[test]
    fn invalid_bodies_are_rejected() {
        assert!(ChatBody::text("", None).is_err());
        assert!(ChatBody::text("\x1b[2J", None).is_err());
        assert!(ChatBody::text(&"x".repeat(MAX_TEXT + 1), None).is_err());
        assert!(ChatBody::text("x", Some("Bad Group")).is_err());
        let bad: &[&str] = &[
            r#"{"text":"x","group":null,"kind":"ack","acked":null,"prev_sent":null}"#,
            r#"{"text":null,"group":null,"kind":"text","acked":null,"prev_sent":null}"#,
            r#"{"text":null,"group":"g","kind":"ack","acked":null,"prev_sent":null}"#,
            r#"{"text":null,"group":null,"kind":"file","acked":null,"prev_sent":null}"#,
            r#"{"text":null,"group":null,"kind":"ack","acked":null}"#,
            r#"{"text":null,"group":null,"kind":"ack","acked":-1,"prev_sent":null}"#,
            r#"{"text":null,"group":null,"kind":"ack","acked":null,"prev_sent":null,"file":null}"#,
            r#"{"text":null,"group":null,"kind":"nope","acked":null,"prev_sent":null}"#,
            r#"{"type":"ping","text":null,"group":null,"kind":"ack","acked":null,"prev_sent":null}"#,
        ];
        for raw in bad {
            assert!(ChatBody::decode(raw.as_bytes()).is_err(), "{raw}");
        }
    }

    #[test]
    fn ids_and_checks_are_where_they_belong_and_nowhere_else() {
        let item = |n| Item { reference: [n; 16], sender: [n; 16], digest: [n; 32] };
        let check = ChatBody::check("friends", vec![item(1), item(2)]).unwrap();
        assert_eq!(open_body(&seal_body(&check).unwrap()).unwrap(), check);
        assert!(seal_body(&ChatBody::check("friends", vec![item(1); MAX_ITEMS]).unwrap()).unwrap().len() <= 16384);
        // A small check looks like any short message or ack.
        assert_eq!(seal_body(&ChatBody::check("friends", vec![item(1)]).unwrap()).unwrap().len(), PADDED_SIZES[0]);
        assert!(ChatBody::check("friends", vec![]).is_err());
        assert!(ChatBody::check("friends", vec![item(1); MAX_ITEMS + 1]).is_err());

        let (group, direct) = (ChatBody::text("x", Some("friends")).unwrap(), ChatBody::text("x", None).unwrap());
        assert!(group.id.is_some() && direct.id.is_none() && group.id != ChatBody::text("x", Some("friends")).unwrap().id);
        assert_eq!((group.clone().with_id([1; 16]).id, direct.clone().with_id([1; 16]).id), (Some([1; 16]), None));
        let wrong = [
            ChatBody { id: None, ..group.clone() },
            ChatBody { id: Some([1; 16]), ..direct.clone() },
            ChatBody { id: Some([1; 16]), ..ChatBody::ack() },
            ChatBody { id: Some([1; 16]), ..check.clone() },
            ChatBody { checks: vec![item(1)], ..group.clone() },
            ChatBody { checks: vec![item(1)], ..ChatBody::ack() },
            ChatBody { group: None, ..check.clone() },
            ChatBody { text: Some("x".into()), ..check.clone() },
        ];
        for body in wrong {
            assert!(body.validate().is_err() && body.encode().is_err(), "{body:?}");
            let raw = json::dumps(&body.to_value(), false).unwrap();
            assert!(ChatBody::decode(raw.as_bytes()).is_err(), "{raw}");
        }
    }

    #[test]
    fn padding_buckets() {
        let largest = MAX_CIPHERTEXT - TAG_SIZE;
        for (len, size) in [(0, 256), (255, 256), (256, 1024), (1023, 1024), (16383, 16384), (16384, largest), (largest - 1, largest)] {
            let padded = pad(&vec![7; len]).unwrap();
            assert_eq!(padded.len(), size, "{len}");
            assert_eq!(unpad(&padded).unwrap(), vec![7; len]);
        }
        assert!(pad(&vec![0; largest]).is_err());
        assert_eq!(pad(b"ok").unwrap().len(), pad(&[b'x'; 200]).unwrap().len());
        // A needlessly large bucket, no marker, a wrong size, trailing junk: all refused.
        let mut big = b"x".to_vec();
        big.push(MARKER);
        big.resize(1024, 0);
        assert!(unpad(&big).is_err());
        assert!(unpad(&[0; 256]).is_err());
        assert!(unpad(&[1; 256]).is_err());
        assert!(unpad(&[MARKER; 300]).is_err());
    }

    #[test]
    fn every_file_part_fills_the_largest_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("small.txt");
        std::fs::write(&path, b"only a few bytes").unwrap();
        let file = crate::files::OutgoingFile::open(&path, crate::files::MAX_FILE_SIZE).unwrap();
        let part = file.parts().unwrap().next().unwrap().unwrap();
        let body = ChatBody::file(part, None).unwrap();
        let sealed = seal_body(&body).unwrap();
        assert_eq!(sealed.len(), MAX_CIPHERTEXT - TAG_SIZE);
        assert_eq!(open_body(&sealed).unwrap(), body);
        // Each body has one sealing: a file part in a smaller size, or a text in a larger one, is refused.
        assert!(open_body(&pad(&body.encode().unwrap()).unwrap()).is_err());
        let text = ChatBody::text("hi", None).unwrap();
        let sealed = seal_body(&text).unwrap();
        assert_eq!(sealed.len(), PADDED_SIZES[0]);
        assert_eq!(open_body(&sealed).unwrap(), text);
        assert!(open_body(&pad_to(&text.encode().unwrap(), 1024).unwrap()).is_err());
        assert!(open_body(&text.encode().unwrap()).is_err()); // not padded at all
    }

    #[test]
    fn the_longest_body_fits_the_largest_padding() {
        let longest = ChatBody {
            acked: Some(u64::MAX),
            prev_sent: Some(u64::MAX),
            ..ChatBody::text(&"😀".repeat(MAX_TEXT), Some(&"g".repeat(32))).unwrap()
        };
        assert!(pad(&longest.encode().unwrap()).is_ok());
        let escaped = ChatBody::text(&"\"".repeat(MAX_TEXT), None).unwrap();
        assert!(pad(&escaped.encode().unwrap()).is_ok());
    }

    #[test]
    fn conversations() {
        let direct = Conversation::Direct("bob".into());
        assert_eq!(direct.recipients(), ["bob"]);
        assert_eq!(direct.group(), None);
        let group = Conversation::group_chat("friends", vec!["bob".into(), "carol".into()]).unwrap();
        assert_eq!(group.recipients(), ["bob", "carol"]);
        assert_eq!(group.group(), Some("friends"));
        assert_eq!(group.to_string(), "friends");
        assert!(Conversation::group_chat("x", vec![]).is_err());
    }
}
