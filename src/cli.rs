// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Command-line interface: `chatty <command>`. Run `chatty --help` for usage.

mod account;
mod administrator;
mod args;
mod ask;
mod bridges;
mod contacts;
mod inbox;
mod onion;
mod profiles;
mod protect;
mod run;
mod setup;
mod shell;
#[cfg(test)]
mod tests;
mod vault;
mod wipe;

use std::sync::Arc;

use clap::Parser;

use crate::client::ClientError;
use crate::hardening::harden_process;
use crate::keystore::{KeyStore, KeyStoreError};
use crate::window;

use account::*;
use administrator::*;
pub use args::*;
pub use ask::*;
use bridges::*;
use contacts::*;
pub use inbox::*;
pub(crate) use onion::INBOX_DIR;
use onion::*;
use profiles::*;
use protect::*;
use run::*;
pub use setup::*;
pub use shell::*;
use vault::*;
use wipe::*;
pub(crate) use wipe::{count_down, panic_erase};

/// Why a command stopped: a user-facing error (printed without a trace), or Ctrl-C at a prompt.
#[derive(Debug)]
pub enum CliError {
    Message(String),
    Interrupted,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Message(text) => f.write_str(text),
            CliError::Interrupted => f.write_str("stopped"),
        }
    }
}

fn fail<T>(text: impl Into<String>) -> Result<T> {
    Err(CliError::Message(text.into()))
}

macro_rules! error_from {
    ($($kind:ty),*) => {$(
        impl From<$kind> for CliError {
            fn from(e: $kind) -> CliError {
                CliError::Message(e.to_string())
            }
        }
    )*};
}

error_from!(KeyStoreError, std::io::Error, ClientError, crate::invite::InviteError, crate::crypto::CryptoError, crate::files::FileError);

type Result<T> = std::result::Result<T, CliError>;

/// Close Chatty to other programs before it reads or asks anything, if `command`
/// handles secrets: the sooner, the less another program can get ready. And say
/// now, not after you typed your passphrase, if your keys cannot be unlocked.
fn protect_early(command: &Command, store: &KeyStore) -> Result<()> {
    match command {
        // It hands over to a child process first, or has nothing to hide.
        Command::Guard { .. } | Command::Profile { .. } => return Ok(()),
        // It opens nothing, and must work next to a spy tool too.
        Command::Wipe(_) => return Ok(()),
        // As you answered just now. (A script is not asked: it is told what is on.)
        Command::Setup => crate::integrity::watch_others(agreed() != Some(false)),
        _ if !store.exists() => return Ok(()), // it only says that you are not set up
        _ => {
            crate::integrity::leave_note_in(&store.home);
            await_permission(store)
        }
    }
    harden_process();
    crate::hardening::refuse_debugger().map_err(CliError::Message)
}

/// In every program, for the installers: they read the version of a new one without running it.
static VERSION: &str = concat!("chatty-version=", env!("CARGO_PKG_VERSION"), ";");

/// Whether this is the part that runs with administrator rights, which nothing of yours comes before.
pub(crate) fn for_administrator(argv: &[String]) -> bool {
    argv.first().is_some_and(|first| first == AS_ADMINISTRATOR)
}

/// Whether `argv` can lead to a chat, which needs Chatty's other parts.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn may_chat(argv: &[String]) -> bool {
    let mut argv = argv.to_vec();
    without_answer(&mut argv);
    let Ok(cli) = Cli::try_parse_from(std::iter::once("chatty".to_owned()).chain(argv)) else { return false };
    matches!(cli.command, None | Some(Command::Chat(_) | Command::Setup | Command::Profile { action: Some(ProfileAction::Create { .. }) }))
}

/// Run `chatty` with `argv` (without the program's name); returns the exit status.
pub fn main(argv: Vec<String>) -> i32 {
    std::hint::black_box(VERSION); // used, so that it is not left out
    if for_administrator(&argv) {
        return as_administrator(&argv[1..]); // before anything of yours is looked at
    }
    #[cfg(target_os = "linux")]
    crate::lockdown::sums::look_at_birth();
    crate::hardening::require_watchdog();
    let mut argv = argv;
    hear_answer(&mut argv);
    if matches!(argv.first().map(String::as_str), Some("help" | "/help")) {
        // how people ask, as in the chat: same as --help
        argv.remove(0);
        argv.push("--help".into());
    }
    if let Some(text) = args::gone(&argv) {
        eprintln!("error: {text}");
        return 2;
    }
    let cli = match Cli::try_parse_from(std::iter::once("chatty".to_owned()).chain(argv)) {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            return e.exit_code();
        }
    };
    // A Tor that Chatty started ends with it, also when tampering stops Chatty.
    crate::integrity::before_stop(crate::tor::stop_all);
    let opened = cli.command.is_none();
    let home = cli.home.clone().unwrap_or_else(default_home);
    // An erase that was cut short comes before anything else, also of a profile that is half gone.
    let named = cli.profile.as_ref().and_then(|name| crate::profiles::path(crate::profiles::base(&home), name).ok());
    // (Not in what only leads to administrator rights: that has no business in your folders.)
    let _open = if matches!(&cli.command, Some(Command::Guard { action: Some(action) }) if action.for_administrators()) {
        None
    } else {
        match finish_wipe(named.as_ref().unwrap_or(&home), opened, matches!(cli.command, Some(Command::Wipe(_)))) {
            Ok(open) => open,
            Err(status) => return status,
        }
    };
    let (home, command) = match (cli.command, &cli.profile) {
        (Some(Command::Profile { action: Some(ProfileAction::Create { name }) }), _) => {
            (create_profile(&home, &name), Some(Command::Setup))
        }
        (command, Some(name)) => (profile_home(&home, name), command),
        (command, None) => (Ok(home), command),
    };
    let home = match home {
        Ok(home) => home,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let store = Arc::new(KeyStore::new(home));
    let command = command.unwrap_or_else(|| if store.exists() { Command::Chat(ChatArgs::default()) } else { Command::Setup });
    if matches!(command, Command::Setup | Command::Chat(_)) {
        offer_protection(&store);
    }
    let result = protect_early(&command, &store).and_then(|()| keep_apart(&command, &store)).and_then(|()| match &command {
        Command::Setup => cmd_setup(&store),
        Command::Invite => cmd_invite(&store),
        Command::Add { yes, code } => cmd_add(code, *yes, &store),
        Command::RemoveContact { name } => cmd_remove_contact(name, &store),
        Command::Contacts => cmd_contacts(&store),
        Command::Passphrase => cmd_passphrase(&store),
        Command::RecoveryCode => cmd_recovery_code(&store),
        Command::Recover => cmd_recover(&store),
        Command::Reanchor => cmd_reanchor(&store),
        Command::Group { action } => cmd_group(action, &store),
        Command::Chat(args) => offer_tie(&store).and_then(|identity| cmd_chat(args, &store, identity)),
        Command::Direct { action } => cmd_direct(action.as_ref().unwrap_or(&DirectAction::Status), &store),
        Command::Profile { .. } => cmd_profiles(&store),
        Command::Bridges { action } => cmd_bridges(action.as_ref().unwrap_or(&BridgesAction::Status), &store),
        Command::Guard { action } => cmd_guard(action.as_ref().unwrap_or(&GuardAction::Status), &store),
        Command::Wipe(args) => cmd_wipe(args, &store),
    });
    window::release();
    match result {
        Ok(()) => 0,
        Err(CliError::Interrupted) => {
            eprintln!("\nstopped"); // Ctrl-C at a prompt
            130
        }
        Err(CliError::Message(e)) => {
            eprintln!("error: {e}");
            if cfg!(windows) && opened && interactive() {
                // Opened from the Start menu, the window would close before you can read why.
                let _ = ask("\nPress Enter to close.");
            }
            1
        }
    }
}
