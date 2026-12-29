// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The commands and their options, as `chatty --help` shows them.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::files::MAX_FILE_SIZE;
use crate::keystore::Protection;

pub(super) fn megabytes(text: &str) -> std::result::Result<u64, String> {
    match text.parse::<u64>() {
        Ok(mb) if mb >= 1 && text.chars().all(|c| c.is_ascii_digit()) && mb <= 1 << 20 => Ok(mb),
        _ => Err(format!("'{text}' is not a number of MB (1 or more)")),
    }
}

/// What to say about a command that is no more: Chatty had relays before 0.5.
pub(super) fn gone(argv: &[String]) -> Option<&'static str> {
    let mut words: Vec<&str> = argv.iter().map(String::as_str).collect();
    for option in ["--home", "--profile"] {
        if let Some(at) = words.iter().position(|word| *word == option) {
            words.drain(at..words.len().min(at + 2));
        }
    }
    words.retain(|word| !word.starts_with('-'));
    match words[..] {
        ["host" | "serve" | "relay" | "tor", ..] | ["direct", "off", ..] => Some(
            "Chatty has no relays any more: it connects you and your friends directly, over Tor. \
             'chatty direct on' shows your invite code for that",
        ),
        _ => None,
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "chatty",
    version,
    about = "End-to-end encrypted chat for friends.",
    after_help = "Without a command: 'setup' the first time, then 'chat'."
)]
pub struct Cli {
    /// Where your keys are kept (default: $CHATTY_HOME or ~/.chatty)
    #[arg(long, value_name = "HOME")]
    pub(super) home: Option<PathBuf>,
    /// Use this profile instead of your default one (see 'chatty profile')
    #[arg(long, value_name = "NAME", global = true)]
    pub(super) profile: Option<String>,
    /// Chat in this terminal, not in Chatty's own window (Linux always does)
    #[arg(long, global = true)]
    pub(super) terminal: bool,
    #[command(subcommand)]
    pub(super) command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub(super) enum Command {
    /// Get started: create your identity, optionally add a friend's invite
    Setup,
    /// Show your invite code and safety number, for friends to add you
    Invite,
    /// Add a friend from their invite code, after verifying it
    Add {
        /// Skip the verification question (for scripts; never switches relays)
        #[arg(long)]
        yes: bool,
        /// Their invite code (chatty3....)
        code: String,
    },
    /// Forget a contact
    RemoveContact { name: String },
    /// List contacts
    Contacts,
    /// Change your passphrase
    Passphrase,
    /// Tie your key to this computer, with a recovery code for the day you need another one. Also replaces a code that someone may have seen
    RecoveryCode,
    /// Open your key on a new computer, with your recovery code and passphrase
    Recover,
    /// Trust store.json after restoring it from a backup on purpose
    Reanchor,
    /// List groups, or create one or add to it
    Group {
        #[command(subcommand)]
        action: Option<GroupAction>,
    },
    /// Chat with your friends: directly, over Tor
    Chat(ChatArgs),
    /// Your address on Tor, where friends reach you, and your invite code for it
    Direct {
        #[command(subcommand)]
        action: Option<DirectAction>,
    },
    /// Your profiles: separate identities, with nothing in common that others could see
    Profile {
        #[command(subcommand)]
        action: Option<ProfileAction>,
    },
    /// The bridges Chatty reaches Tor through, for where Tor is blocked
    Bridges {
        #[command(subcommand)]
        action: Option<BridgesAction>,
    },
    /// How Chatty's memory is protected; turn on the kernel guard (ring 0)
    Guard {
        #[command(subcommand)]
        action: Option<GuardAction>,
    },
    /// Erase Chatty from this computer: your key, contacts and settings, for good. Asks first
    Wipe(WipeArgs),
}

#[derive(Args, Debug, Clone, Default)]
pub(super) struct WipeArgs {
    /// The homes of your other profiles too
    #[arg(long)]
    pub(super) all: bool,
    /// The files your friends sent you too (without this you are asked, and they stay unless you say yes)
    #[arg(long)]
    pub(super) received: bool,
    /// The installed program too, and the Tor it downloaded
    #[arg(long)]
    pub(super) program: bool,
    /// Do not ask (for scripts)
    #[arg(long)]
    pub(super) yes: bool,
    /// Count down first (Chatty runs this itself, after it found a debugger)
    #[arg(long, hide = true, conflicts_with_all = ["all", "received", "program", "yes"])]
    pub(super) countdown: bool,
    /// Keep the terminal for the countdown in this process (Chatty runs this itself)
    #[arg(long, hide = true, value_name = "PID", conflicts_with = "countdown")]
    pub(super) wait_for: Option<i32>,
}

#[derive(Subcommand, Debug)]
pub(super) enum DirectAction {
    /// Show your address (the default)
    Status,
    /// Make your address, if you have none (it needs Tor, and offers to get it), and show your invite code
    On,
}

#[derive(Subcommand, Debug)]
pub(super) enum ProfileAction {
    /// List your profiles (the default)
    List,
    /// Make a new one, and set it up. Its name is for you only: friends never see it
    Create { name: String },
}

#[derive(Subcommand, Debug)]
pub(super) enum BridgesAction {
    /// Show your bridges (the default)
    Status,
    /// Use the bridges in a file, one on each line, in place of those you have
    Set { file: PathBuf },
    /// Reach Tor without bridges
    Off,
}

#[derive(Subcommand, Debug)]
pub(super) enum GuardAction {
    /// Show how Chatty's memory is protected (the default)
    Status,
    /// Turn on every protection that this computer can run: one question, and your system asks for your password once
    On {
        /// Do not ask (you agree to what 'chatty guard on' explains)
        #[arg(long)]
        yes: bool,
    },
    /// Go back to what Chatty does without your permission. Asks for your passphrase
    Off,
    /// Load the kernel guard: no other program, administrator included, can then debug Chatty or open its memory. Asks first; needs administrator rights once
    Install {
        /// Do not ask (you agree to what 'chatty guard install' explains)
        #[arg(long)]
        yes: bool,
        /// Also load it at every start-up, with a system service (systemd)
        #[arg(long)]
        boot: bool,
    },
    /// Whether Chatty may look at the programs running on this computer for ones that try to read it
    Watch {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Move Chatty's program where only an administrator can change it, so malware running as you can't replace it. Asks first; needs administrator rights once, and again for each new version
    Lock {
        /// Do not ask (you agree to what 'chatty guard lock' explains)
        #[arg(long)]
        yes: bool,
        /// Move it back into your own folder
        #[arg(long)]
        undo: bool,
    },
    /// Whether Chatty may look at the devices connected to this computer for ones that can read its memory or type for you
    Devices {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Whether Chatty erases your key from this computer when it finds a debugger attached while it is open, after 60 seconds in which you can stop it. Off unless you turn it on
    Erase {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Whether the chats are covered while another window is in front
    Cover {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Lock the chat window after so many minutes without a key or click (10 unless you change it; 0: only when you lock it)
    LockAfter {
        #[arg(value_parser = clap::value_parser!(u32).range(0..=i64::from(Protection::MOST_MINUTES)))]
        minutes: u32,
    },
    /// Forget messages so many minutes after you read them (60 unless you change it; 0: only when it locks or you quit)
    ClearAfter {
        #[arg(value_parser = clap::value_parser!(u32).range(0..=i64::from(Protection::MOST_MINUTES)))]
        minutes: u32,
    },
    /// Replace the locked Chatty with another version of it. The installers use this
    Upgrade {
        /// The new program
        file: PathBuf,
        /// Its SHA-256
        sha256: String,
        /// Also one that is not among Chatty's releases on GitHub, such as one you built
        #[arg(long)]
        allow_elsewhere: bool,
        /// Also an older version than this one
        #[arg(long)]
        allow_older: bool,
    },
    /// Unload the kernel guard (and its start-up service)
    Remove {
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
}

impl GuardAction {
    /// Whether it is all about the program and the kernel guard, and needs nothing of your Chatty folder.
    pub(super) fn for_administrators(&self) -> bool {
        matches!(self, GuardAction::Install { .. } | GuardAction::Lock { .. } | GuardAction::Remove { .. } | GuardAction::Upgrade { .. })
    }
}

#[derive(Subcommand, Debug)]
pub(super) enum GroupAction {
    /// Create a group of contacts
    Create {
        name: String,
        #[arg(required = true)]
        members: Vec<String>,
    },
    /// Add a contact to a group
    Add { name: String, member: String },
}

#[derive(Args, Debug, Clone)]
pub(super) struct ChatArgs {
    /// The largest file you send or accept, in MB
    #[arg(long, value_name = "MB", value_parser = megabytes, default_value_t = MAX_FILE_SIZE >> 20)]
    pub(super) max_file_size: u64,
    /// A plain prompt instead of the full-screen app (e.g. for screen readers)
    #[arg(long)]
    pub(super) simple: bool,
    /// Appear offline: your address is not on Tor, and nobody is contacted until you write to them. Those you write to see you
    #[arg(long)]
    pub(super) offline: bool,
}

impl Default for ChatArgs {
    fn default() -> Self {
        ChatArgs { max_file_size: MAX_FILE_SIZE >> 20, simple: false, offline: false }
    }
}
