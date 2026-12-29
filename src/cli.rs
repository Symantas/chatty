// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Command-line interface: `chatty <command>`. Run `chatty --help` for usage.

mod account;
mod act;
mod administrator;
mod args;
mod ask;
mod bridges;
mod contacts;
mod doing;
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
use crate::welcome::own;
use crate::{ui, window};

use account::*;
pub use act::*;
use administrator::*;
pub use args::*;
pub use ask::*;
use bridges::*;
use contacts::*;
use doing::Doing;
pub use inbox::*;
pub(crate) use onion::INBOX_DIR;
use onion::*;
use profiles::*;
pub(crate) use protect::AGREED;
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

/// Whether all is asked and said in Chatty's own window, and nothing in a terminal. (Not while someone draws in it.)
fn windowed() -> bool {
    ui::open().map(ui::leave).is_some()
}

/// Do `what` in Chatty's own window, if there is one.
fn in_window<T>(what: impl FnOnce(&mut ui::Window) -> T) -> Option<T> {
    let mut window = ui::open()?;
    let done = what(&mut window);
    ui::leave(window);
    Some(done)
}

/// Say why Chatty ends: in its own window until that is closed, or in the terminal. Whether it was in the window.
fn say_error(error: &str) -> bool {
    let said = in_window(|window| own::trouble(window, &for_window(error)).is_ok()) == Some(true);
    if !said {
        eprintln!("error: {error}");
    }
    said
}

/// A sentence for Chatty's own window, where there are no commands.
fn for_window(text: &str) -> String {
    let text = if text.contains("'chatty recover'") {
        "This computer's keyring does not have what your key is tied to. Your recovery code opens it, together with your passphrase"
    } else {
        text
    };
    let text = [
        ("To tie it later: chatty recovery-code", "To tie it later, make a recovery code in Settings"),
        ("make a new profile instead: chatty profile create NAME", "make a new profile instead, in Settings"),
    ]
    .into_iter()
    .fold(text.to_owned(), |text, (command, button)| text.replace(command, button));
    let mut letters = text.chars();
    let mut text: String = letters.next().into_iter().flat_map(char::to_uppercase).chain(letters).collect();
    if !text.ends_with(['.', '!', '?', ':']) {
        text.push('.');
    }
    text
}

/// Close Chatty to other programs before it reads or asks anything, if `command`
/// handles secrets: the sooner, the less another program can get ready. And say
/// now, not after you typed your passphrase, if your keys cannot be unlocked.
fn protect_early(command: &Command, store: &KeyStore) -> Result<()> {
    match command {
        // It hands over to a child process first, or has nothing to hide.
        Command::Guard { .. } | Command::Profile { .. } => return Ok(()),
        // It opens nothing, and must work next to a spy tool too.
        Command::Wipe(_) => return Ok(()),
        // In its own window nothing of Chatty Guard is on until you turn it on there.
        Command::Setup if windowed() => crate::integrity::watch_others(agreed() == Some(true)),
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

/// What `argv` asks for, if it can lead to a chat.
fn chat_asked(argv: &[String]) -> Option<Cli> {
    let mut argv = argv.to_vec();
    without_answer(&mut argv);
    let cli = Cli::try_parse_from(std::iter::once("chatty".to_owned()).chain(argv)).ok()?;
    let chats = matches!(
        cli.command,
        None | Some(Command::Chat(_) | Command::Setup | Command::Profile { action: Some(ProfileAction::Create { .. }) })
    );
    chats.then_some(cli)
}

/// Whether `argv` can lead to a chat, which needs Chatty's other parts.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn may_chat(argv: &[String]) -> bool {
    chat_asked(argv).is_some()
}

/// Whether what `argv` leads to is shown in Chatty's own window, and in no terminal. Only Windows has that window so far.
pub fn own_window(argv: &[String]) -> bool {
    cfg!(windows) && wants_window(argv)
}

fn wants_window(argv: &[String]) -> bool {
    chat_asked(argv).is_some_and(|cli| !cli.terminal && !matches!(cli.command, Some(Command::Chat(ChatArgs { simple: true, .. }))))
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
    // (Not in what only leads to administrator rights: that has no business in your folders.)
    let for_administrators = matches!(&cli.command, Some(Command::Guard { action: Some(action) }) if action.for_administrators());
    if !for_administrators && !matches!(cli.command, Some(Command::Wipe(_))) {
        move_beside(&home);
    }
    // An erase that was cut short comes before anything else, also of a profile that is half gone.
    let named = cli.profile.as_ref().and_then(|name| crate::profiles::path(&crate::profiles::base(&home), name).ok());
    let _open = if for_administrators {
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
            // (the launcher shows a failure itself, unless it was shown)
            return u8::from(!say_error(&e.to_string())).into();
        }
    };
    let store = Arc::new(KeyStore::new(home));
    let command = command.unwrap_or_else(|| if store.exists() { Command::Chat(ChatArgs::default()) } else { Command::Setup });
    if matches!(command, Command::Setup | Command::Chat(_)) && !windowed() {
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
            let said = say_error(&e);
            if !said && cfg!(windows) && opened && interactive() {
                // Opened from the Start menu, the window would close before you can read why.
                let _ = ask("\nPress Enter to close.");
            }
            u8::from(!said).into()
        }
    }
}
