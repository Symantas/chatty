// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Your inbox: the onion address where your friends reach you, while your chat is open.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::client::Contacts;
use crate::crypto::PublicIdentity;
use crate::keystore::{KeyStore, KeyStoreError, Relay};
use crate::logging::{self, Level, Log};
use crate::screen::{notice, Screen};
use crate::tls::{certificate_fingerprint, ensure_certificate, format_fingerprint, prepare_relay_directory};
use crate::tor;
use crate::tor_auth::{self, Access, FindAccess};

use super::*;

/// The port of an inbox, at its onion address.
pub const INBOX_PORT: u16 = 7878;

pub fn describe_relay(relay: &Relay) -> String {
    match &relay.fingerprint {
        None => format!("{relay} (certificate checked by your system's certificate authorities)"),
        Some(fingerprint) => format!("{relay} (certificate {})", format_fingerprint(fingerprint)),
    }
}

/// How an address on Tor starts and ends: enough to tell two apart, as
/// nobody can make another address that has both.
pub fn address_ends(address: &Relay) -> String {
    let name = address.host.trim_end_matches(".onion");
    let end = name.len().saturating_sub(8);
    match (name.get(..8), name.get(end..)) {
        (Some(first), Some(last)) if name.len() > 16 => format!("{first} … {last}"),
        _ => address.to_string(),
    }
}

/// Make a Tor onion service in `directory` (or find the one you had: its keys
/// are kept), and a certificate for its address. Tor runs only for a moment, and nobody can find it then.
pub(super) fn make_onion(directory: &Path, port: u16) -> Result<Relay> {
    prepare_relay_directory(directory)?; // before Tor writes anything there
    let address = match starts_for_us() {
        #[cfg(any(target_os = "linux", windows))]
        Some(launcher) => {
            let directory = std::path::absolute(directory)?;
            let home = directory.parent().ok_or_else(|| CliError::Message("the inbox is in no folder".into()))?;
            launcher.make_address(home, port).map_err(CliError::Message)?
        }
        _ => {
            let service = tor::OnionService::start(directory, port, tor::Place::here(port), false, tor_auth::nobody(), logging::silent());
            service.map_err(CliError::Message)?.address.clone()
        }
    };
    let (cert, _) = ensure_certificate(directory, &address)?;
    Relay::new(&address, port, Some(certificate_fingerprint(&cert)?)).map_err(CliError::Message)
}

/// Who starts other programs in place of this process: with a window of Chatty's own on Windows it can't, as they would have its
/// limits (see `crate::sandbox::windows::close_win32k`), and Tor, for one, ends at once with those.
#[cfg(any(target_os = "linux", windows))]
pub(super) fn starts_for_us() -> Option<Arc<crate::parts::launcher::Launcher>> {
    crate::parts::launcher().filter(|launcher| launcher.has_window())
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(super) fn starts_for_us() -> Option<std::convert::Infallible> {
    None
}

/// Install this Chatty for you.
pub(super) fn install_here() -> std::result::Result<(), String> {
    match starts_for_us() {
        #[cfg(any(target_os = "linux", windows))]
        Some(launcher) => launcher.install(),
        _ => crate::install::install(),
    }
}

/// Get Chatty's own Tor: see [`crate::tor_bundle::get_asked`], and if you were not `asked`, [`crate::tor_bundle::get`].
pub(super) fn get_tor(asked: bool, progress: &dyn Fn(usize)) -> std::result::Result<(), String> {
    match starts_for_us() {
        #[cfg(any(target_os = "linux", windows))]
        Some(launcher) => launcher.get_tor(asked),
        _ if asked => crate::tor_bundle::get_asked(progress),
        _ => crate::tor_bundle::get(progress),
    }
}

pub(super) fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

/// Start a Tor of Chatty's own for the onion service `name`, whose keys are in
/// `directory`, sending connections to `inbox` and a way to reach others.
pub(super) async fn run_onion_service(
    directory: &Path,
    name: &str,
    port: u16,
    inbox: tor::Place,
    access: FindAccess,
    log: Log,
) -> Result<tor::OnionService> {
    if let Some(note) = crate::bridges::take_note() {
        log(Level::Warning, &note);
    }
    let owned = directory.to_owned();
    let start = move || {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(launcher) = crate::parts::launcher::does_the_rest() {
            return launcher.start_tor(Some(port), access, log); // (it knows the folder and your inbox)
        }
        tor::OnionService::start(&owned, port, inbox, true, access, log)
    };
    let service = tokio::task::spawn_blocking(start).await.map_err(|e| CliError::Message(e.to_string()))?.map_err(CliError::Message)?;
    if service.address != name {
        return fail(format!(
            "the onion service's keys are for {}, not {name}; did they change? Put {} back from a backup, or remove it and run 'chatty direct on' for a new address",
            service.address,
            directory.display()
        ));
    }
    Ok(service)
}

/// The same Tor, but nobody can reach you through it: you appear offline.
pub(super) async fn run_unpublished(directory: &Path, access: FindAccess, log: Log) -> Result<tor::OnionService> {
    if let Some(note) = crate::bridges::take_note() {
        log(Level::Warning, &note);
    }
    let owned = directory.to_owned();
    let start = move || {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(launcher) = crate::parts::launcher::does_the_rest() {
            return launcher.start_tor(None, access, log);
        }
        tor::OnionService::unpublished(&owned, access, log)
    };
    tokio::task::spawn_blocking(start).await.map_err(|e| CliError::Message(e.to_string()))?.map_err(CliError::Message)
}

/// The warnings of your inbox, while this chat is open.
///
/// The same one is shown at most once a minute, and at most a few a minute:
/// enough to know, never enough to flood your chat.
pub struct InboxNotices {
    screen: Arc<dyn Screen>,
    /// Warning -> when it was last shown.
    pub(super) shown: Mutex<Vec<(String, Instant)>>,
}

impl InboxNotices {
    pub const REPEAT_AFTER: Duration = Duration::from_secs(60);
    pub const MOST_PER_MINUTE: usize = 5;

    pub fn new(screen: Arc<dyn Screen>) -> InboxNotices {
        InboxNotices { screen, shown: Mutex::default() }
    }

    /// A record of the inbox's log: only its warnings are for you.
    pub fn log(&self, level: Level, text: &str) {
        if level < Level::Warning {
            return;
        }
        let text = format!("your inbox: {text}");
        let text = if level < Level::Error { text } else { format!("WARNING: {text}") };
        self.tell(&text, "your inbox has more warnings; not all are shown");
    }

    /// Show `text`, unless it was shown just now, or enough others were: then `rest`, once.
    fn tell(&self, text: &str, rest: &str) {
        let now = Instant::now();
        let text = {
            let mut shown = self.shown.lock().unwrap();
            shown.retain(|(_, at)| now.duration_since(*at) < Self::REPEAT_AFTER);
            let text = if shown.len() < Self::MOST_PER_MINUTE { text } else { rest };
            if shown.iter().any(|(seen, _)| seen == text) {
                return;
            }
            shown.push((text.to_owned(), now));
            text
        };
        self.screen.show(notice(text));
    }
}

/// Who your inbox lets in: you and your verified contacts,
/// re-read at every login, so adding or removing a friend takes effect at once.
///
/// Fails closed: while the store cannot be trusted (tampered with, rolled back,
/// missing), nobody is admitted, and the reason is
/// logged. The inbox stays open so that a fixed store (or 'chatty
/// reanchor') brings it back without a restart.
pub struct LiveMembers {
    pub store: Arc<KeyStore>,
    pub log: Log,
}

impl Contacts for LiveMembers {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        let current = (|| -> std::result::Result<_, KeyStoreError> {
            let (contacts, username, key) = (self.store.contacts()?, self.store.username()?, self.store.public_key()?);
            Ok(if name == username { Some(key) } else { contacts.get(name).copied() })
        })();
        current.unwrap_or_else(|e| {
            (self.log)(Level::Error, &format!("admitting nobody: your contact list cannot be trusted: {e}"));
            None
        })
    }
}

/// Who may find your inbox, and whose you can find: your contacts, looked up again each
/// time it is asked, as [`LiveMembers`] does. While the store cannot be trusted, that is nobody.
pub(super) fn live_access(store: Arc<KeyStore>) -> FindAccess {
    let known: Mutex<(u64, Access)> = Mutex::default(); // of this version of the store
    Arc::new(move || {
        let Ok(snapshot) = store.snapshot() else { return Access::default() };
        let mut known = known.lock().unwrap();
        if known.0 != snapshot.version || known.1.secret.is_none() {
            *known = (snapshot.version, store.access(&snapshot).unwrap_or_default());
        }
        known.1.clone()
    })
}

pub(super) fn clock() -> String {
    crate::logging::local_time().strftime("%H:%M").to_string()
}
