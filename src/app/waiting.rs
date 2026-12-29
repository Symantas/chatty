// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What you asked for in Chatty's own window, and the chat has not taken yet. The queue between the two carries only numbers;
//! what they stand for is here, where a lock reaches it.
//!
//! A message is kept as a draft is: encrypted from the moment you press Enter, until it is sent or goes back into the box.
//! All else, a passphrase among it, is wiped as Chatty locks.

use super::*;
use crate::seal::{Reader, Seal, Sealed};

const PLACE: &[u8] = b"waiting";

struct Message {
    number: u32,
    to: Conversation,
    text: Sealed,
    /// It was not sent, and goes back into the box as soon as it can.
    back: bool,
}

impl Message {
    fn is_for(&self, chat: Option<&str>) -> bool {
        key_of(Some(&self.to)).as_deref() == chat
    }
}

#[derive(Default)]
pub(super) struct Waiting {
    messages: Vec<Message>,
    acts: Vec<(u32, Act)>,
}

impl Waiting {
    pub fn write(&mut self, seal: &Seal, number: u32, to: Conversation, text: &str) {
        self.messages.push(Message { number, to, text: seal.close(PLACE, text.as_bytes()), back: false });
    }

    pub fn ask(&mut self, number: u32, act: Act) {
        self.acts.push((number, act));
    }

    /// What this number stands for. A message stays here until it is known what [`Came`] of it. None: it went as Chatty locked.
    pub fn take(&mut self, number: u32) -> Option<Act> {
        if let Some(message) = self.message(number) {
            return Some(Act::Write(message.to.clone()));
        }
        let at = self.acts.iter().position(|(known, _)| *known == number)?;
        Some(self.acts.remove(at).1)
    }

    /// Chatty locks: only what forgets something is still done.
    pub fn lock(&mut self) {
        self.acts.retain(|(_, act)| matches!(act, Act::CodeDropped));
    }

    fn message(&self, number: u32) -> Option<&Message> {
        self.messages.iter().find(|message| message.number == number && !message.back)
    }

    /// Whether this is a message that is still to be sent.
    pub fn holds(&self, number: u32) -> bool {
        self.message(number).is_some()
    }

    /// Nothing while Chatty is locked.
    pub fn text(&self, seal: &Seal, number: u32) -> Option<Zeroizing<String>> {
        text(seal, &self.message(number)?.text)
    }

    /// Those for `chat` that wait, the oldest first.
    pub fn shown(&self, seal: &Seal, chat: Option<&str>) -> Vec<String> {
        let here = self.messages.iter().filter(|message| message.is_for(chat));
        here.filter_map(|message| text(seal, &message.text)).map(|text| text.as_str().to_owned()).collect()
    }

    /// Under the new open key, after a lock.
    pub fn settle(&mut self, reader: &Reader) {
        for message in &mut self.messages {
            if let Some(again) = reader.again(PLACE, &message.text) {
                message.text = again;
            }
        }
    }
}

fn text(seal: &Seal, sealed: &Sealed) -> Option<Zeroizing<String>> {
    let bytes = seal.read(PLACE, sealed)?;
    Some(Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()))
}

impl State {
    /// What came of the message with this number.
    pub(super) fn message_came(&mut self, number: u32, came: Came) {
        let Some(at) = self.waiting.messages.iter().position(|message| message.number == number) else { return };
        let Came::Refused(why) = came else {
            self.waiting.messages.remove(at);
            if let Came::Sent(line) = came {
                self.show(line);
            }
            return;
        };
        let message = &mut self.waiting.messages[at];
        message.back = true;
        let (name, group) = (message.to.name().to_owned(), message.to.group().is_some());
        if !why.is_empty() {
            self.show(notice(&why).in_chat(chat_key(&name, group), false));
        }
        self.give_back();
    }

    /// Messages that were not sent go back into the box of their chat, before what you wrote there since. They stay where they
    /// are while Chatty is locked, and while one that you wrote after them still waits: so they are in order again.
    pub(super) fn give_back(&mut self) {
        if self.seal.is_locked() {
            return;
        }
        let messages = &mut self.waiting.messages;
        let last = |message: &Message, after: &[Message]| !after.iter().any(|other| key_of(Some(&other.to)) == key_of(Some(&message.to)));
        while let Some(at) = (0..messages.len()).rev().find(|&at| messages[at].back && last(&messages[at], &messages[at + 1..])) {
            let message = messages.remove(at);
            let Some(text) = text(&self.seal, &message.text) else { continue };
            let chat = key_of(Some(&message.to));
            let here = chat == self.input_of && !self.answering;
            let input = if here { &mut self.input } else { self.drafts.entry(chat).or_default() };
            input.put_back(&self.seal, &text);
        }
    }

    /// You close the window, or leave in another way: also what only just begins has to end then.
    pub(super) fn leave(&self, typed: &Typing) {
        self.left.send_replace(true);
        let _ = typed.send(Typed::Leave);
    }
}

#[cfg(test)]
mod tests;
