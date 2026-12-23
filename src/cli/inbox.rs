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

use super::*;

/// The port of an inbox, at its onion address.
pub const INBOX_PORT: u16 = 7878;

pub fn describe_relay(relay: &Relay) -> String {
    match &relay.fingerprint {
        None => format!("{relay} (certificate checked by your system's certificate authorities)"),
        Some(fingerprint) => format!("{relay} (certificate {})", format_fingerprint(fingerprint)),
    }
}

/// How an address on Tor starts and ends: enough to compare it out loud, as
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
/// are kept), and a certificate for its address. Tor runs only for a moment.
pub(super) fn make_onion(directory: &Path, port: u16) -> Result<Relay> {
    prepare_relay_directory(directory)?; // before Tor writes anything there
    let service = tor::OnionService::start(directory, port, port, false, logging::silent()).map_err(CliError::Message)?;
    let address = service.address.clone();
    drop(service);
    let (cert, _) = ensure_certificate(directory, &address)?;
    Relay::new(&address, port, Some(certificate_fingerprint(&cert)?)).map_err(CliError::Message)
}

pub(super) fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

/// Start a Tor of Chatty's own for the onion service `name`, whose keys are in
/// `directory`, sending connections to `tor_port` and a way to reach others.
pub(super) async fn run_onion_service(directory: &Path, name: &str, port: u16, tor_port: u16, log: Log) -> Result<tor::OnionService> {
    if let Some(note) = crate::bridges::take_note() {
        log(Level::Warning, &note);
    }
    let owned = directory.to_owned();
    let service = tokio::task::spawn_blocking(move || tor::OnionService::start(&owned, port, tor_port, true, log))
        .await
        .map_err(|e| CliError::Message(e.to_string()))?
        .map_err(CliError::Message)?;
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
pub(super) async fn run_unpublished(directory: &Path, log: Log) -> Result<tor::OnionService> {
    if let Some(note) = crate::bridges::take_note() {
        log(Level::Warning, &note);
    }
    let owned = directory.to_owned();
    tokio::task::spawn_blocking(move || tor::OnionService::unpublished(&owned, log))
        .await
        .map_err(|e| CliError::Message(e.to_string()))?
        .map_err(CliError::Message)
}

/// Your inbox, while this chat is open: who asks to chat with you, and its warnings.
///
/// A friend who is not your contact yet is turned away by your inbox, which
/// has checked that they hold the key they log in with. They are kept in
/// `requests` for /accept, so you never need their invite code: comparing
/// safety numbers is what makes the key trustworthy, as it is for a code.
///
/// Anyone on the internet can knock, as often as they like, so only the
/// latest requests are kept, the same notice is shown at most once a minute,
/// and at most a few a minute of each kind: enough to know, never enough to
/// flood your chat. Requests and warnings are counted apart, so that strangers
/// who knock cannot hide a warning. A friend who waits knocks again every few
/// seconds, which keeps their request among the latest.
pub struct InboxNotices {
    /// username -> the key they proved, oldest first.
    pub requests: Arc<Mutex<Vec<(String, PublicIdentity)>>>,
    screen: Arc<dyn Screen>,
    /// Requests: notice -> when it was last shown.
    pub(super) shown: Mutex<Vec<(String, Instant)>>,
    /// Warnings: the same.
    warned: Mutex<Vec<(String, Instant)>>,
}

impl InboxNotices {
    pub const REPEAT_AFTER: Duration = Duration::from_secs(60);
    pub const MOST_PER_MINUTE: usize = 5;
    pub const MOST_REQUESTS: usize = 200;

    pub fn new(screen: Arc<dyn Screen>) -> InboxNotices {
        InboxNotices { requests: Arc::default(), screen, shown: Mutex::default(), warned: Mutex::default() }
    }

    /// Your inbox turned `username` away: not one of your contacts.
    pub fn knock(&self, username: &str, key: PublicIdentity) {
        {
            let mut requests = self.requests.lock().unwrap();
            requests.retain(|(name, _)| name != username);
            requests.push((username.to_owned(), key)); // the latest key they came with
            let extra = requests.len().saturating_sub(Self::MOST_REQUESTS);
            requests.drain(..extra);
        }
        let text = format!("{username} wants to chat with you. Call them, compare safety numbers, and let them in: /accept {username}");
        self.tell(&self.shown, &text, "more people want to chat with you; not all are shown. /accept lists them");
    }

    /// A record of the inbox's log: only its warnings are for you.
    pub fn log(&self, level: Level, text: &str) {
        if level < Level::Warning {
            return;
        }
        let text = format!("your inbox: {text}");
        let text = if level < Level::Error { text } else { format!("WARNING: {text}") };
        self.tell(&self.warned, &text, "your inbox has more warnings; not all are shown");
    }

    /// Show `text`, unless `shown` has it or enough others: then `rest`, once.
    fn tell(&self, shown: &Mutex<Vec<(String, Instant)>>, text: &str, rest: &str) {
        let now = Instant::now();
        let text = {
            let mut shown = shown.lock().unwrap();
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

pub(super) fn clock() -> String {
    crate::logging::local_time().strftime("%H:%M").to_string()
}
