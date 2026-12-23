// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The commands and their options, as `chatty --help` shows them.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::files::MAX_FILE_SIZE;
use crate::protocol::check_server_name;
use crate::tls::parse_fingerprint;
use crate::tor;

use super::*;

/// A relay's name: a hostname or IP address, lowercased.
pub(super) fn relay_name(text: &str) -> std::result::Result<String, String> {
    let name = text.to_lowercase();
    check_server_name("name", &name).map_err(|_| format!("'{text}' is not a hostname or IP address"))?;
    Ok(name)
}

/// A TCP port a relay listens on.
pub(super) fn port_number(text: &str) -> std::result::Result<u16, String> {
    match text.parse::<u32>() {
        Ok(port) if (1..65536).contains(&port) => Ok(port as u16),
        _ => Err(format!("'{text}' is not a port number (1-65535)")),
    }
}

/// The port a relay listens on; 0 picks a free one.
pub(super) fn listen_port(text: &str) -> std::result::Result<u16, String> {
    if text == "0" {
        Ok(0)
    } else {
        port_number(text)
    }
}

pub(super) fn megabytes(text: &str) -> std::result::Result<u64, String> {
    match text.parse::<u64>() {
        Ok(mb) if mb >= 1 && text.chars().all(|c| c.is_ascii_digit()) && mb <= 1 << 20 => Ok(mb),
        _ => Err(format!("'{text}' is not a number of MB (1 or more)")),
    }
}

pub(super) fn fingerprint_arg(text: &str) -> std::result::Result<[u8; 32], String> {
    parse_fingerprint(text)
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
        /// Their invite code (chatty1.... or chatty2....)
        code: String,
    },
    /// Show or set the relay you chat on
    Relay(RelayArgs),
    /// Forget a contact
    RemoveContact { name: String },
    /// List contacts
    Contacts,
    /// Trust store.json after restoring it from a backup on purpose
    Reanchor,
    /// List groups, or create one or add to it
    Group {
        #[command(subcommand)]
        action: Option<GroupAction>,
    },
    /// Make this computer the relay: find its address, open the port on your router, and add the relay to your invite
    Host {
        #[arg(long, value_parser = port_number, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// As a Tor onion service: no IP address in your invite, nothing opened on your router (needs Tor installed; friends need Tor on)
        #[arg(long)]
        onion: bool,
    },
    /// Run a relay server
    Serve(ServeArgs),
    /// Connect to a relay and chat (default: your saved relay)
    Chat(ChatArgs),
    /// Reach your relay only through Tor, so it never learns your IP address
    Tor {
        #[command(subcommand)]
        action: Option<TorAction>,
    },
    /// Chat without a relay: you and your friends connect directly, over Tor
    Direct {
        #[command(subcommand)]
        action: Option<DirectAction>,
    },
    /// How Chatty's memory is protected; turn on the kernel guard (ring 0)
    Guard {
        #[command(subcommand)]
        action: Option<GuardAction>,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum TorAction {
    /// Show whether Tor is on, and check that Tor answers (the default)
    Status,
    /// From now on, reach relays only through Tor: never directly, not even while Tor is not running
    On {
        /// Where Tor listens (SOCKS5). Tor Browser: 127.0.0.1:9150
        #[arg(long, default_value = tor::DEFAULT_SOCKS)]
        socks: SocketAddr,
    },
    /// Reach relays directly again: they then see your IP address
    Off {
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum DirectAction {
    /// Show whether relay-free mode is on (the default)
    Status,
    /// From now on, chat without a relay, and make your inbox (needs Tor installed)
    On,
    /// Chat through a relay again
    Off {
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum GuardAction {
    /// Show how Chatty's memory is protected (the default)
    Status,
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
        /// Only the part of --undo that needs administrator rights (on Windows, Chatty runs this itself)
        #[arg(long, hide = true, requires = "undo")]
        as_administrator: bool,
    },
    /// Whether Chatty may look at the devices connected to this computer for ones that can read its memory or type for you
    Devices {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Unload the kernel guard (and its start-up service)
    Remove {
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args, Debug)]
pub(super) struct RelayArgs {
    /// The relay's name, e.g. relay.example.org
    #[arg(value_parser = relay_name)]
    pub(super) host: Option<String>,
    #[arg(long, value_parser = port_number, default_value_t = DEFAULT_PORT)]
    pub(super) port: u16,
    /// SHA-256 of the relay's own certificate, as 'chatty serve' prints it (without: the certificate must be signed by a certificate authority)
    #[arg(long, value_parser = fingerprint_arg)]
    pub(super) fingerprint: Option<[u8; 32]>,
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
pub(super) struct ServeArgs {
    /// The address friends use to connect, e.g. relay.example.org (default: your relay on this computer, found and set up by itself)
    #[arg(long, value_parser = relay_name)]
    pub(super) name: Option<String>,
    #[arg(long, default_value = "0.0.0.0")]
    pub(super) host: String,
    /// Default: your relay's, or 7878
    #[arg(long, value_parser = listen_port)]
    pub(super) port: Option<u16>,
    /// JSON allowlist {username: public key} (default: you and your contacts)
    #[arg(long)]
    pub(super) members: Option<PathBuf>,
    /// Where the relay's own certificate is kept (default: relay/ in your Chatty home)
    #[arg(long)]
    pub(super) dir: Option<PathBuf>,
    /// Use this TLS certificate (PEM) instead of the relay's own
    #[arg(long)]
    pub(super) tls_cert: Option<PathBuf>,
    /// TLS private key (PEM) of --tls-cert
    #[arg(long)]
    pub(super) tls_key: Option<PathBuf>,
    /// Set your relay up as a Tor onion service (if it is not one yet): see 'chatty host --onion'
    #[arg(long)]
    pub(super) onion: bool,
    #[arg(short, long)]
    pub(super) verbose: bool,
}

#[derive(Args, Debug, Clone)]
pub(super) struct ChatArgs {
    /// A relay other than your saved one
    #[arg(value_parser = relay_name)]
    pub(super) host: Option<String>,
    #[arg(long, value_parser = port_number)]
    pub(super) port: Option<u16>,
    /// The relay's certificate fingerprint, as 'chatty serve' prints it (without: a certificate authority must vouch for its certificate)
    #[arg(long, value_parser = fingerprint_arg)]
    pub(super) fingerprint: Option<[u8; 32]>,
    /// The largest file you send or accept, in MB
    #[arg(long, value_name = "MB", value_parser = megabytes, default_value_t = MAX_FILE_SIZE >> 20)]
    pub(super) max_file_size: u64,
    /// A plain prompt instead of the full-screen app (e.g. for screen readers)
    #[arg(long)]
    pub(super) simple: bool,
}

impl Default for ChatArgs {
    fn default() -> Self {
        ChatArgs { host: None, port: None, fingerprint: None, max_file_size: MAX_FILE_SIZE >> 20, simple: false }
    }
}
