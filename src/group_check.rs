// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Whether everyone in a group got the same message.
//!
//! A group message is sent as one encrypted copy per member (see
//! `chats::Conversation`), so its sender could write something else to each, or
//! leave someone out, and nobody would know. So each copy carries the same
//! random id, and those who got one tell each other, a few seconds later, what
//! they got, as a digest:
//!
//! - the same id with another digest: a warning that names the sender and the
//!   friend who says so. Either may be lying, and nobody else can tell which:
//!   messages are not signed, so that nobody can prove to others what you wrote;
//! - an id that never arrives here: one quiet notice.
//!
//! What a check says is only its sender's word, and it is only listened to if
//! both of them are in *your* group of that name. It is sent only to members of
//! your own group, as groups are lists that each keeps for themselves, and yours may
//! hold someone whom the sender left out on purpose. So a check has neither the id nor
//! the sender's key in it, nor anything to guess the text from: see [`Item`].
//! Whoever did not get the message learns that someone wrote to the group,
//! and who it was only if they have that person's key.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use crate::chats::{ChatBody, MessageId};
use crate::client::{Contacts, Listener};
use crate::crypto::{push_prefixed, sha256, PublicIdentity};
use crate::files::Fate;
use crate::protocol::ProtocolError;

const DIGEST_DOMAIN: &[u8] = b"chatty/group-check/v1/digest";
const REFERENCE_DOMAIN: &[u8] = b"chatty/group-check/v1/reference";
const SENDER_DOMAIN: &[u8] = b"chatty/group-check/v1/sender";

/// Items in one check message, at most.
pub const MAX_ITEMS: usize = 100;
/// A sender's files hold up the notice of a missing message for this many times the grace, at most:
/// else someone who leaves you out could keep it from you with a few stray file parts.
const MOST_WAITS: u32 = 30;
/// Messages remembered per sender, to compare with what others say: the newest.
const REMEMBERED: usize = 500;
/// Items waiting to be told to one friend, at most, per sender: the newest.
const WAITING: usize = 200;
/// Messages that one friend speaks of and that did not arrive (yet), at most.
const AWAITED: usize = 200;
/// Friends whose word on one missing message is kept, to compare it if it comes after all.
const WITNESSES: usize = 16;
/// The same warning (the same people, the same group) again at the earliest after this.
const NOTICE_INTERVAL: Duration = Duration::from_secs(600);

/// What a check says about one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    /// Names the message to those who have it: made from its random id, which nobody else can guess.
    pub reference: [u8; 16],
    /// Names its sender to those who know their key.
    pub sender: [u8; 16],
    /// Of the sender, group, id and content. The id keeps others from finding the content by trying.
    pub digest: [u8; 32],
}

impl Item {
    pub const SIZE: usize = 64;

    /// About a message with the content `content` (see [`content_of`]) that `sender` sent.
    pub fn new(sender: &PublicIdentity, group: &str, id: &MessageId, content: &[u8]) -> Item {
        let reference = truncated(&[REFERENCE_DOMAIN, sender.raw(), id]);
        let mut all = [DIGEST_DOMAIN, sender.raw()].concat();
        push_prefixed(&mut all, group.as_bytes());
        all.extend_from_slice(id);
        push_prefixed(&mut all, content);
        Item { reference, sender: Item::sender_tag(&reference, sender), digest: sha256(&all) }
    }

    fn sender_tag(reference: &[u8; 16], sender: &PublicIdentity) -> [u8; 16] {
        truncated(&[SENDER_DOMAIN, reference, sender.raw()])
    }

    pub fn encode_all(items: &[Item]) -> Vec<u8> {
        items.iter().flat_map(|item| [item.reference.as_slice(), &item.sender, &item.digest].concat()).collect()
    }

    pub fn decode_all(raw: &[u8]) -> Result<Vec<Item>, ProtocolError> {
        if raw.is_empty() || !raw.len().is_multiple_of(Item::SIZE) || raw.len() > MAX_ITEMS * Item::SIZE {
            return Err(ProtocolError::invalid("checks: invalid size"));
        }
        let item = |raw: &[u8]| Item {
            reference: raw[..16].try_into().expect("16 bytes"),
            sender: raw[16..32].try_into().expect("16 bytes"),
            digest: raw[32..].try_into().expect("32 bytes"),
        };
        Ok(raw.as_chunks::<{ Item::SIZE }>().0.iter().map(|raw| item(raw)).collect())
    }
}

fn truncated(parts: &[&[u8]]) -> [u8; 16] {
    sha256(&parts.concat())[..16].try_into().expect("16 of 32 bytes")
}

/// What members compare of a message: a text itself, or a file's name, size and SHA-256.
/// None for a body without an id: a direct message, or a file's earlier parts.
fn content_of(body: &ChatBody) -> Option<Vec<u8>> {
    body.id?;
    if let Some(text) = &body.text {
        return Some([b"T", text.as_bytes()].concat());
    }
    let file = body.file.as_ref()?;
    let mut content = b"F".to_vec();
    push_prefixed(&mut content, file.name.as_bytes());
    content.extend_from_slice(&file.size.to_be_bytes());
    content.extend_from_slice(&file.digest?);
    Some(content)
}

/// Shared by all your connections: in a group, some friends are at your inbox,
/// and you are at the inboxes of others.
pub struct GroupCheck {
    contacts: Arc<dyn Contacts>,
    listener: Arc<dyn Listener>,
    /// How long a message may take to arrive here once a friend has it, and how
    /// long a check waits for a session with whom it is for.
    grace: Duration,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// By sender, the oldest first.
    received: HashMap<String, VecDeque<Item>>,
    /// By the friend they are for, the oldest first.
    waiting: HashMap<String, VecDeque<Waiting>>,
    /// By reference.
    awaited: HashMap<[u8; 16], Awaited>,
    /// Whom each connection has a session with.
    sessions: HashMap<u64, HashSet<String>>,
    /// Since when there has been one, on any connection.
    since: HashMap<String, Instant>,
    /// When a sender's file for a group last moved on: what they send later may have to wait for it.
    sending: HashMap<String, Instant>,
    told: HashMap<(bool, String, String), Instant>,
    connections: u64,
}

struct Waiting {
    since: Instant,
    sender: String,
    group: String,
    item: Item,
}

/// A message that friends have, and that has not arrived here.
struct Awaited {
    sender: String,
    group: String,
    until: Instant,
    /// It is told then, whatever else its sender sends.
    latest: Instant,
    /// Who has it, and what they got.
    witnesses: Vec<(String, [u8; 32])>,
}

impl GroupCheck {
    pub fn new(contacts: Arc<dyn Contacts>, listener: Arc<dyn Listener>, grace: Duration) -> GroupCheck {
        GroupCheck { contacts, listener, grace, state: Mutex::default() }
    }

    /// A number for a new connection, for [`GroupCheck::sessions`].
    pub fn connection(&self) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.connections += 1;
        state.connections
    }

    /// Whom `connection` has a session with now.
    pub fn sessions(&self, connection: u64, with: HashSet<String>, now: Instant) {
        let mut state = self.state.lock().unwrap();
        let State { sessions, since, .. } = &mut *state;
        sessions.insert(connection, with);
        sessions.retain(|_, with| !with.is_empty());
        since.retain(|name, _| sessions.values().any(|with| with.contains(name)));
        for name in sessions.values().flatten() {
            since.entry(name.clone()).or_insert(now);
        }
    }

    /// `sender`, whose key is `key`, sent this body: remember it, to compare it and to tell the others.
    /// `file`: what became of the file it is a part of. One that is not saved has not arrived, whatever
    /// its last part says of it: the others are not told of it, and you are, unless you know already.
    pub fn received(&self, sender: &str, key: &PublicIdentity, body: &ChatBody, file: Option<Fate>, now: Instant) {
        if body.file.is_some() != file.is_some() || (file == Some(Fate::Ignored) && body.id.is_some()) {
            return;
        }
        let Some(group) = body.group.as_ref().filter(|_| !body.is_automatic()) else { return };
        let members = self.contacts.group(group);
        if !members.iter().any(|member| member == sender) {
            return; // not a group of yours: shown as unconfirmed, and nobody to compare it with
        }
        let mut state = self.state.lock().unwrap();
        let (Some(id), Some(content)) = (&body.id, content_of(body)) else {
            state.sending.insert(sender.to_owned(), now); // part of a file
            return;
        };
        let item = Item::new(key, group, id, &content);
        let mut notices = Vec::new();
        let known = state.received.entry(sender.to_owned()).or_default();
        if let Some(before) = known.iter().find(|known| known.reference == item.reference) {
            if before.digest != item.digest && state.may_tell(true, sender, sender, now) {
                notices.push(format!(
                    "WARNING: {sender} sent you two different messages in the group {group} as if they were one: others may have got only one of them"
                ));
            }
        } else {
            known.push_back(item);
            if known.len() > REMEMBERED {
                known.pop_front();
            }
            if let Some(awaited) = state.awaited.remove(&item.reference) {
                for (witness, digest) in awaited.witnesses {
                    if digest != item.digest && state.may_tell(true, sender, &witness, now) {
                        notices.push(differs(sender, &witness, group));
                    }
                }
            }
        }
        let others = members.into_iter().filter(|member| member != sender && file != Some(Fate::Refused));
        for member in others {
            let queue = state.waiting.entry(member).or_default();
            // Whoever sends a lot takes the place of their own messages only.
            if queue.iter().filter(|waiting| waiting.sender == sender).count() >= WAITING {
                let oldest = queue.iter().position(|waiting| waiting.sender == sender).expect("counted");
                queue.remove(oldest);
            }
            queue.push_back(Waiting { since: now, sender: sender.to_owned(), group: group.clone(), item });
        }
        drop(state);
        self.tell(notices);
    }

    /// Something waits to be told to `peer`.
    pub fn waits_for(&self, peer: &str) -> bool {
        self.state.lock().unwrap().waiting.contains_key(peer)
    }

    /// What to tell `peer` now, about one group; None if there is nothing (more).
    pub fn take(&self, peer: &str, now: Instant) -> Option<(String, Vec<Item>)> {
        let mut state = self.state.lock().unwrap();
        let queue = state.waiting.get_mut(peer)?;
        let mut items: Vec<Item> = Vec::new();
        let mut group = None;
        queue.retain(|waiting| {
            if now >= waiting.since + self.grace {
                return false; // too late: they would take it for a message that never came
            }
            if items.len() == MAX_ITEMS || group.as_ref().is_some_and(|group| *group != waiting.group) {
                return true;
            }
            group.get_or_insert_with(|| waiting.group.clone());
            items.push(waiting.item);
            false
        });
        if queue.is_empty() {
            state.waiting.remove(peer);
        }
        let group = group?;
        // They may have been taken out of the group just now.
        self.contacts.group(&group).iter().any(|member| member == peer).then_some((group, items))
    }

    /// `peer` tells what they got in `group`.
    pub fn told(&self, peer: &str, group: &str, items: &[Item], now: Instant) {
        let members = self.contacts.group(group);
        if !members.iter().any(|member| member == peer) {
            return;
        }
        let keys: Vec<(String, PublicIdentity)> = members
            .into_iter()
            .filter(|member| member != peer) // of their own messages they have nothing to tell
            .filter_map(|member| self.contacts.get(&member).map(|key| (member, key)))
            .collect();
        let mut notices = Vec::new();
        let mut state = self.state.lock().unwrap();
        for item in items {
            let Some((sender, _)) = keys.iter().find(|(_, key)| Item::sender_tag(&item.reference, key) == item.sender) else {
                continue; // your own, or someone's who is not in your group
            };
            let known = state.received.get(sender).and_then(|known| known.iter().find(|known| known.reference == item.reference));
            if let Some(known) = known {
                if known.digest != item.digest && state.may_tell(true, sender, peer, now) {
                    notices.push(differs(sender, peer, group));
                }
                continue;
            }
            if let Some(awaited) = state.awaited.get_mut(&item.reference) {
                if awaited.witnesses.len() < WITNESSES && !awaited.witnesses.iter().any(|(name, _)| name == peer) {
                    awaited.witnesses.push((peer.to_owned(), item.digest));
                }
                continue;
            }
            // Without a session all that time, it may have been sent while you could not get it:
            // before you started Chatty, say.
            let reachable = state.since.get(sender).is_some_and(|since| *since + self.grace <= now);
            let from_them =
                state.awaited.values().filter(|awaited| awaited.witnesses.first().is_some_and(|(name, _)| name == peer)).count();
            if reachable && from_them < AWAITED {
                let witnesses = vec![(peer.to_owned(), item.digest)];
                let awaited = Awaited {
                    sender: sender.clone(),
                    group: group.to_owned(),
                    until: now + self.grace,
                    latest: now + MOST_WAITS * self.grace,
                    witnesses,
                };
                state.awaited.insert(item.reference, awaited);
            }
        }
        drop(state);
        self.tell(notices);
    }

    /// Say what has not arrived in time. Called every few seconds.
    pub fn overdue(&self, now: Instant) {
        let mut notices = Vec::new();
        let mut state = self.state.lock().unwrap();
        let mut late = Vec::new();
        let State { awaited, sending, since, .. } = &mut *state;
        sending.retain(|_, last| now < *last + self.grace);
        awaited.retain(|_, awaited| {
            if now < awaited.until {
                return true;
            }
            if sending.contains_key(&awaited.sender) && now < awaited.latest {
                awaited.until = (now + self.grace).min(awaited.latest); // a file is still coming in, perhaps this one
                return true;
            }
            if since.contains_key(&awaited.sender) {
                let witness = awaited.witnesses.first().map(|(name, _)| name.clone()).unwrap_or_default();
                late.push((awaited.sender.clone(), awaited.group.clone(), witness));
            }
            false
        });
        for (sender, group, witness) in late {
            if state.may_tell(false, &sender, &group, now) {
                notices.push(format!(
                    "{witness} says {sender} sent a message to the group {group} that did not reach you: it was lost, or {sender} left you out"
                ));
            }
        }
        drop(state);
        self.tell(notices);
    }

    fn tell(&self, notices: Vec<String>) {
        notices.iter().for_each(|text| self.listener.on_notice(text));
    }
}

impl State {
    /// `different`: contents differ (else: one never came). `other` is the friend or group it is about.
    fn may_tell(&mut self, different: bool, sender: &str, other: &str, now: Instant) -> bool {
        self.told.retain(|_, last| now < *last + NOTICE_INTERVAL);
        let key = (different, sender.to_owned(), other.to_owned());
        if self.told.contains_key(&key) {
            return false;
        }
        self.told.insert(key, now);
        true
    }
}

fn differs(sender: &str, witness: &str, group: &str) -> String {
    format!(
        "WARNING: {witness} got another message from {sender} in the group {group} than you did, though {sender}'s Chatty sent them as one. \
         {sender} or {witness} may be lying: compare what you got, on another channel"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;

    const GRACE: Duration = Duration::from_secs(60);

    #[derive(Default)]
    struct Notices(Mutex<Vec<String>>);

    impl Listener for Notices {
        fn on_message(&self, _: &str, _: &str, _: Option<&str>) {}
        fn on_notice(&self, text: &str) {
            self.0.lock().unwrap().push(text.into());
        }
    }

    struct Friends(HashMap<String, PublicIdentity>, Vec<String>);

    impl Contacts for Friends {
        fn get(&self, name: &str) -> Option<PublicIdentity> {
            self.0.get(name).copied()
        }
        fn group(&self, name: &str) -> Vec<String> {
            if name == "friends" {
                self.1.clone()
            } else {
                vec![]
            }
        }
    }

    struct Setup {
        check: GroupCheck,
        notices: Arc<Notices>,
        keys: HashMap<String, PublicIdentity>,
        start: Instant,
    }

    /// Carol's, whose group has alice, bob and dave in it. Mallory is a contact, but not in it.
    fn carol() -> Setup {
        let keys: HashMap<String, PublicIdentity> =
            ["alice", "bob", "dave", "mallory"].map(|name| (name.to_owned(), *Identity::generate().public())).into();
        let members = ["alice", "bob", "dave"].map(String::from).to_vec();
        let notices = Arc::new(Notices::default());
        let check = GroupCheck::new(Arc::new(Friends(keys.clone(), members)), notices.clone(), GRACE);
        let start = Instant::now();
        check.sessions(1, keys.keys().cloned().collect(), start);
        Setup { check, notices, keys, start: start + GRACE }
    }

    impl Setup {
        fn item(&self, sender: &str, body: &ChatBody) -> Item {
            Item::new(&self.keys[sender], body.group.as_ref().unwrap(), &body.id.unwrap(), &content_of(body).unwrap())
        }
        fn receive(&self, sender: &str, body: &ChatBody) {
            self.check.received(sender, &self.keys[sender], body, body.file.as_ref().map(|_| Fate::Saved), self.start);
        }
        fn notices(&self) -> Vec<String> {
            std::mem::take(&mut *self.notices.0.lock().unwrap())
        }
    }

    fn text(text: &str) -> ChatBody {
        ChatBody::text(text, Some("friends")).unwrap()
    }

    #[test]
    fn the_same_message_is_no_news_and_another_one_names_both() {
        let s = carol();
        let body = text("yes");
        let other = ChatBody { text: Some("no".into()), ..body.clone() };
        s.receive("alice", &body);
        s.check.told("bob", "friends", &[s.item("alice", &body)], s.start);
        assert!(s.notices().is_empty());
        for _ in 0..2 {
            s.check.told("bob", "friends", &[s.item("alice", &other)], s.start);
            // said once
        }
        let said = s.notices();
        assert!(said.len() == 1 && said[0].contains("WARNING") && said[0].contains("alice") && said[0].contains("bob"), "{said:?}");
        // Another friend who says so is another matter.
        s.check.told("dave", "friends", &[s.item("alice", &other)], s.start);
        assert!(s.notices()[0].contains("dave"));
        s.check.overdue(s.start + 2 * GRACE);
        assert!(s.notices().is_empty());
    }

    #[test]
    fn a_check_that_comes_before_the_message_counts_too() {
        let s = carol();
        let body = text("yes");
        let other = ChatBody { text: Some("no".into()), ..body.clone() };
        s.check.told("bob", "friends", &[s.item("alice", &body)], s.start);
        s.check.told("dave", "friends", &[s.item("alice", &other)], s.start);
        s.receive("alice", &body);
        let said = s.notices();
        assert!(said.len() == 1 && said[0].contains("dave"), "{said:?}");
        s.check.overdue(s.start + 2 * GRACE);
        assert!(s.notices().is_empty());
    }

    #[test]
    fn one_id_for_two_messages_is_told() {
        let s = carol();
        let body = text("yes");
        s.receive("alice", &body);
        s.receive("alice", &body);
        assert!(s.notices().is_empty());
        s.receive("alice", &ChatBody { text: Some("no".into()), ..body.clone() });
        assert!(s.notices()[0].contains("alice sent you two different messages"));
        // Someone else's message with the same id is another message.
        s.receive("bob", &ChatBody { text: Some("no".into()), ..body });
        assert!(s.notices().is_empty());
    }

    #[test]
    fn what_never_comes_is_told_once_after_a_while() {
        let s = carol();
        let items: Vec<Item> = (0..3).map(|n| s.item("alice", &text(&format!("without you {n}")))).collect();
        s.check.told("bob", "friends", &items, s.start);
        s.check.told("dave", "friends", &items, s.start);
        s.check.overdue(s.start + GRACE - Duration::from_secs(1));
        assert!(s.notices().is_empty());
        s.check.overdue(s.start + GRACE);
        let said = s.notices();
        assert!(said.len() == 1 && said[0].contains("did not reach you") && !said[0].contains("WARNING"), "{said:?}");
        s.check.overdue(s.start + 3 * GRACE);
        assert!(s.notices().is_empty());
    }

    #[test]
    fn nothing_is_missed_without_a_session_or_during_a_file() {
        // The session is too young: the message may be from before it.
        let s = carol();
        s.check.sessions(1, HashSet::new(), s.start);
        s.check.sessions(1, HashSet::from(["alice".into()]), s.start);
        s.check.told("bob", "friends", &[s.item("alice", &text("before"))], s.start);
        s.check.overdue(s.start + GRACE);
        assert!(s.notices().is_empty());
        // The session is gone before the time is up: its end was told already.
        let s = carol();
        s.check.told("bob", "friends", &[s.item("alice", &text("now"))], s.start);
        s.check.sessions(1, HashSet::new(), s.start);
        s.check.overdue(s.start + GRACE);
        assert!(s.notices().is_empty());
        // Another connection still has one.
        let s = carol();
        s.check.sessions(2, HashSet::from(["alice".into()]), s.start);
        s.check.sessions(1, HashSet::new(), s.start);
        s.check.told("bob", "friends", &[s.item("alice", &text("now"))], s.start);
        s.check.overdue(s.start + GRACE);
        assert_eq!(s.notices().len(), 1);
        // A slow file from alice holds up what she sends after it.
        let s = carol();
        s.check.told("bob", "friends", &[s.item("alice", &text("after the file"))], s.start);
        let part = ChatBody { id: None, ..text("part") };
        s.check.received("alice", &s.keys["alice"], &part, None, s.start + GRACE / 2);
        s.check.overdue(s.start + GRACE);
        assert!(s.notices().is_empty());
        s.check.overdue(s.start + 2 * GRACE);
        assert_eq!(s.notices().len(), 1);
    }

    #[test]
    fn a_file_counts_as_received_only_once_it_is_saved() {
        let part = crate::files::FilePart {
            transfer: [1; 16],
            name: "plan.pdf".into(),
            size: 3,
            index: 0,
            count: 1,
            digest: Some([7; 32]),
            data: vec![1, 2, 3],
        };
        let file = ChatBody { text: None, kind: crate::chats::Kind::File, file: Some(part), ..text("no text") };
        // The rest of one you were told is refused holds up the notice, as that of any other does.
        let s = carol();
        s.check.told("bob", "friends", &[s.item("alice", &file)], s.start);
        let earlier = ChatBody { id: None, ..file.clone() };
        s.check.received("alice", &s.keys["alice"], &earlier, Some(Fate::Ignored), s.start + GRACE / 2);
        s.check.overdue(s.start + GRACE);
        assert!(s.notices().is_empty());
        // What becomes of it, whether bob's word on it is news, and whether bob is told of it.
        for (fate, missing, told) in [(Fate::Saved, false, true), (Fate::Refused, false, false), (Fate::Ignored, true, false)] {
            let s = carol();
            s.check.received("alice", &s.keys["alice"], &file, Some(fate), s.start);
            assert_eq!(s.check.waits_for("bob"), told, "{fate:?}");
            s.check.told("bob", "friends", &[s.item("alice", &file)], s.start);
            s.check.overdue(s.start + GRACE);
            let notices = s.notices();
            assert_eq!(notices.iter().any(|notice| notice.contains("did not reach you")), missing, "{fate:?}: {notices:?}");
        }
    }

    #[test]
    fn stray_file_parts_do_not_hide_that_you_were_left_out() {
        let s = carol();
        s.check.told("bob", "friends", &[s.item("alice", &text("without you"))], s.start);
        let part = ChatBody { id: None, ..text("part") };
        for step in 1..=2 * MOST_WAITS {
            let now = s.start + step * GRACE / 2;
            s.check.received("alice", &s.keys["alice"], &part, None, now);
            s.check.overdue(now);
            assert!(step == 2 * MOST_WAITS || s.notices.0.lock().unwrap().is_empty(), "not before: it may be a big file");
        }
        assert_eq!(s.notices().len(), 1);
    }

    #[test]
    fn only_members_of_your_own_group_have_a_say() {
        let s = carol();
        let body = text("yes");
        let other = ChatBody { text: Some("no".into()), ..body.clone() };
        s.receive("alice", &body);
        let (item, missing) = (s.item("alice", &other), s.item("alice", &text("never sent")));
        s.check.told("mallory", "friends", &[item, missing], s.start); // not a member
        s.check.told("bob", "others", &[item, missing], s.start); // no such group here
        s.check.told("bob", "friends", &[s.item("mallory", &body), s.item("bob", &body)], s.start); // about no other member
        s.receive("mallory", &body);
        s.check.overdue(s.start + 2 * GRACE);
        assert!(s.notices().is_empty());
        assert_eq!(s.check.take("mallory", s.start), None);
        assert_eq!(s.check.take("alice", s.start), None, "alice knows what she sent");
        let told = Some(("friends".to_owned(), vec![s.item("alice", &body)]));
        assert_eq!(s.check.take("bob", s.start), told);
        assert_eq!(s.check.take("bob", s.start), None);
        assert_eq!(s.check.take("dave", s.start + GRACE), None, "too late");
    }

    /// One who was left out may know the sender, but not the id, the key or the text.
    #[test]
    fn a_check_does_not_give_away_what_it_is_about() {
        let s = carol();
        let (one, two) = (text("yes"), text("yes"));
        let (first, second) = (s.item("alice", &one), s.item("alice", &two));
        assert!(first.reference != second.reference && first.sender != second.sender && first.digest != second.digest);
        let raw = Item::encode_all(&[first]);
        for secret in [one.id.unwrap().as_slice(), s.keys["alice"].raw(), b"yes"] {
            assert!(!raw.windows(secret.len()).any(|w| w == secret));
        }
    }

    /// Every part of a message counts, and none can pass for another.
    #[test]
    fn a_digest_is_of_all_of_the_message() {
        let s = carol();
        let (alice, bob) = (s.keys["alice"], s.keys["bob"]);
        let item = Item::new(&alice, "friends", &[1; 16], b"Tyes");
        let others = [
            Item::new(&bob, "friends", &[1; 16], b"Tyes"),
            Item::new(&alice, "friendz", &[1; 16], b"Tyes"),
            Item::new(&alice, "friends", &[2; 16], b"Tyes"),
            Item::new(&alice, "friends", &[1; 16], b"Tyes!"),
        ];
        assert!(others.iter().all(|other| other.digest != item.digest));
        assert_eq!(others[1].reference, item.reference, "another group is another content, not another message");
    }

    #[test]
    fn a_file_is_compared_once_it_is_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("photo.bin");
        std::fs::write(&path, vec![7; 300_000]).unwrap();
        let file = crate::files::OutgoingFile::open(&path, crate::files::MAX_FILE_SIZE).unwrap();
        let bodies: Vec<ChatBody> =
            file.parts().unwrap().map(|part| ChatBody::file(part.unwrap(), Some("friends")).unwrap().with_id([5; 16])).collect();
        assert!(bodies.len() == 2 && bodies[0].id.is_none() && bodies[1].id == Some([5; 16]));
        let s = carol();
        s.receive("alice", &bodies[0]);
        assert!(!s.check.waits_for("bob"));
        s.receive("alice", &bodies[1]);
        assert!(s.check.waits_for("bob"));
        let edits: [fn(&mut crate::files::FilePart); 3] =
            [|part| part.name.push('x'), |part| part.size += 1, |part| part.digest = Some([0; 32])];
        for (witness, edit) in ["bob", "dave", "bob"].into_iter().zip(edits) {
            let mut other = bodies[1].clone();
            edit(other.file.as_mut().unwrap());
            assert_ne!(s.item("alice", &other).digest, s.item("alice", &bodies[1]).digest);
            s.check.told(witness, "friends", &[s.item("alice", &other)], s.start);
        }
        assert_eq!(s.notices().len(), 2, "each friend's word once");
        // The id of a send is the same in every copy, but its transfer number need not be.
        let mut copy = bodies[1].clone();
        copy.file.as_mut().unwrap().transfer = [9; 16];
        assert_eq!(s.item("alice", &copy), s.item("alice", &bodies[1]));
    }

    #[test]
    fn memory_is_bounded_and_each_uses_up_only_their_own() {
        let s = carol();
        let first = text("from bob");
        s.receive("bob", &first);
        for n in 0..2 * REMEMBERED {
            s.receive("alice", &text(&n.to_string()));
        }
        let invented: Vec<Item> = (0..2 * AWAITED).map(|n| s.item("alice", &text(&format!("invented {n}")))).collect();
        invented.chunks(MAX_ITEMS).for_each(|items| s.check.told("bob", "friends", items, s.start));
        {
            let state = s.check.state.lock().unwrap();
            assert_eq!(state.received["alice"].len(), REMEMBERED);
            assert_eq!(state.received["bob"].len(), 1);
            assert_eq!(state.waiting["dave"].len(), WAITING + 1);
            assert_eq!(state.awaited.len(), AWAITED);
        }
        let (_, items) = s.check.take("dave", s.start).unwrap();
        assert_eq!((items.len(), items[0]), (MAX_ITEMS, s.item("bob", &first)));
    }

    #[test]
    fn items_read_back_and_other_sizes_are_refused() {
        let s = carol();
        let items: Vec<Item> = (0..MAX_ITEMS).map(|n| s.item("alice", &text(&n.to_string()))).collect();
        let raw = Item::encode_all(&items);
        assert_eq!(Item::decode_all(&raw).unwrap(), items);
        for bad in [&raw[..0], &raw[..63], &raw[..65], &[raw.as_slice(), &[0; 64]].concat()] {
            assert!(Item::decode_all(bad).is_err());
        }
    }
}
