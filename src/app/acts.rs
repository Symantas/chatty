// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What you do in Chatty's own window, where there are buttons instead of commands: each [`Act`] goes to the chat
//! (`cli::ChatShell::act`) with a number, and what [`Came`] of it comes back with the same number.
//!
//! No line of text is made of it on the way, so what a friend wrote, or what is in a code, can't be read as a command.
//! The chat checks each as it checks a typed command, and asks for your passphrase where that does.

use zeroize::Zeroizing;

use crate::chats::Conversation;
use crate::cli::Typed;
use crate::screen::Line;

/// Something for the chat to do. What only the window does, such as locking or clearing a chat, is none.
pub enum Act {
    /// Send the message with this number to this chat. The screen has its text (see `Screen::message`), and lets go of it once
    /// it is known what came of it: [`Came::Sent`], or it goes back into the box.
    Write(Conversation),
    /// Look at a friend's invite code: [`Came::Compare`], [`Came::Address`], or [`Came::Done`] if there is nothing to ask.
    Check(String),
    /// The numbers are the same: add the friend with this code.
    Add(String),
    /// Take the new address in this code, instead of `had`: the one that was shown (see [`Came::Address`]).
    Readdress {
        code: String,
        had: String,
    },
    /// The numbers of a friend you have, to compare them again: [`Came::Compare`].
    Numbers(String),
    Remove(String),
    NewGroup {
        name: String,
        members: Vec<String>,
    },
    GroupAdd {
        group: String,
        member: String,
    },
    /// Whether friends can reach you.
    Reach(bool),
    /// What the page of settings shows: [`Came::Settings`].
    Look,
    Choose(Choice),
    /// Another passphrase. The first is the one you have.
    Passphrase(Typed, Zeroizing<String>),
    /// Make a recovery code, with your passphrase: [`Came::Code`].
    NewCode(Typed),
    /// The code, typed from the paper: from now on it counts.
    CodeWritten(Zeroizing<String>),
    /// You would rather not: all stays as it was.
    CodeDropped,
    /// The bridges to reach Tor through, line by line. Empty: none.
    Bridges(String),
    /// Turn Chatty Guard on or off.
    Guard(bool),
    OpenProfile(String),
    NewProfile(String),
}

/// What becomes of the chats while another window is in front.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Away {
    Stay,
    /// Until you come back.
    Hide,
    /// Until you type your passphrase.
    Lock,
}

/// A setting that your signed store keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// While another window is in front.
    Away(Away),
    /// Minutes. 0: never by itself.
    LockAfter(u32),
    /// Minutes. 0: when it locks.
    ClearAfter(u32),
}

/// What came of an [`Act`].
pub enum Came {
    Done,
    /// The message is sent: this is how the chat shows it.
    Sent(Line),
    /// Done, and this is to be said about it: a sentence.
    Said(String),
    /// Not done: why, in a sentence. Empty if you know, as when you left the page for your passphrase.
    Refused(String),
    Compare(Compare),
    /// A friend you have comes with another address.
    Address {
        name: String,
        /// How the one you saved and the new one start and end.
        had: String,
        new: String,
        code: String,
    },
    /// Write this down.
    Code(Zeroizing<String>),
    /// You talk to this one now.
    Talk(Conversation),
    Settings(Box<Settings>),
}

/// Two numbers to read to each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compare {
    pub name: String,
    /// Each of eight groups with a space between.
    pub theirs: String,
    pub yours: String,
    /// The code of someone new. None: a friend you have.
    pub code: Option<String>,
}

/// What the page of settings shows, besides what the window knows itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub guard: Guard,
    /// None: this computer can't have a recovery code. Else whether there is one.
    pub recovery: Option<bool>,
    /// The bridges you use, line by line. Empty: none.
    pub bridges: String,
    /// The profile that is open, and the others.
    pub profile: String,
    pub others: Vec<String>,
}

/// Chatty Guard. The protections that need no permission are always on, whatever it says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guard {
    Off,
    /// What is missing, a few words each.
    Partly(Vec<String>),
    /// All that this computer can run. What it can't, if anything: a sentence.
    On(Option<String>),
}

/// What the chat hears next from a screen.
pub enum Wish {
    Line(String),
    /// With its number, for the answer.
    Act(u32, Act),
}
