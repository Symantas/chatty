// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Command-line interface: `chatty <command>`. Run `chatty --help` for usage.

use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use crossterm::event::KeyEvent;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::app::{ChatApp, ChatList};
use crate::chats::Conversation;
use crate::client::{Client, ClientError, Contacts, Listener, LoginError, LoginFailure, Options, Security, Target};
use crate::crypto::{Identity, PublicIdentity};
use crate::files::{clean_name, file_saved, human_size, FileInbox, FilePart, InboxLimits, OutgoingFile, SentLately, MAX_FILE_SIZE};
use crate::guard;
use crate::hardening::harden_process;
use crate::hosting::{self, Address};
use crate::install;
use crate::invite::Invite;
use crate::keystore::{make_private_dir, KeyStore, KeyStoreError, Relay, TorSetting};
use crate::lockdown;
use crate::logging::{self, Level, Log};
use crate::mesh::{self, Mesh, MeshConfig};
use crate::protocol::{self, check_server_name, valid_username};
use crate::screen::{chat_key, notice, BoxFuture, Line, PlainScreen, Screen, SimpleScreen, Style, YES_OR_NO};
use crate::server::{OnRefused, RelayConfig, RelayServer};
use crate::tls::{
    certificate_fingerprint, ensure_certificate, format_fingerprint, holds_certificate, parse_fingerprint, prepare_relay_directory,
    server_config,
};
use crate::tor;
use crate::tor_bundle;
use crate::welcome::{self, Allowed, End, Me, Trouble};
use crate::window;

pub const DEFAULT_PORT: u16 = 7878;
pub const MIN_PASSPHRASE: usize = 8;
/// Seconds between tries, while the relay's host has not let you in yet.
const WAIT_TO_BE_LET_IN: Duration = Duration::from_secs(5);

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

// --- helpers --------------------------------------------------------------------------

#[allow(deprecated)] // fixed on Windows since Rust 1.85, which this needs
pub fn user_home() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_home() -> PathBuf {
    match std::env::var_os("CHATTY_HOME") {
        Some(home) if !home.is_empty() => PathBuf::from(home),
        _ => user_home().join(".chatty"),
    }
}

/// A person at a terminal, who can answer questions as they come.
fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn read_stdin_line() -> Option<String> {
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end_matches(['\n', '\r']).to_owned()),
    }
}

fn ask(prompt: &str) -> Result<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    match read_stdin_line() {
        Some(answer) => Ok(answer.trim().to_owned()),
        None => fail("stopped: no answer"),
    }
}

fn confirm(question: &str) -> Result<bool> {
    if std::io::stdin().is_terminal() && !window::quiet() {
        return Err(CliError::Interrupted);
    }
    Ok(["y", "yes"].contains(&ask(&format!("{question} [y/N] "))?.to_lowercase().as_str()))
}

fn confirm_default_yes(question: &str) -> bool {
    match ask(&format!("{question} [Y/n] ")) {
        Ok(answer) => ["", "y", "yes"].contains(&answer.to_lowercase().as_str()),
        Err(_) => {
            println!(); // input ended
            false
        }
    }
}

/// The longest passphrase accepted, in bytes. Its buffer is this big from the
/// start and never grows: a `String` that grows moves its text to a bigger
/// allocation and frees the old one *without* wiping it, which would leave
/// pieces of the passphrase in freed memory.
pub const MAX_SECRET_BYTES: usize = 1024;

/// Where a passphrase is typed into.
pub fn empty_secret() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(MAX_SECRET_BYTES))
}

/// Add `text` to a secret without reallocating it; false (and nothing added) if it does not fit.
pub fn push_secret(secret: &mut String, text: &str) -> bool {
    debug_assert!(secret.capacity() >= MAX_SECRET_BYTES);
    if secret.len() + text.len() > MAX_SECRET_BYTES {
        return false;
    }
    secret.push_str(text);
    true
}

/// A passphrase read from `input`, one line, at most [`MAX_SECRET_BYTES`]: for scripts.
pub fn read_secret_line<R: BufRead>(input: &mut R) -> Result<Zeroizing<String>> {
    // +2 for the line ending; the buffer is never reallocated, so never left unwiped.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SECRET_BYTES + 2));
    let read = <&mut R as std::io::Read>::take(input, MAX_SECRET_BYTES as u64 + 2).read_until(b'\n', &mut bytes);
    match read {
        Ok(0) | Err(_) => return fail("stopped: no passphrase"),
        Ok(_) => {}
    }
    let cut_off = bytes.last() != Some(&b'\n') && bytes.len() == MAX_SECRET_BYTES + 2;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if cut_off || bytes.len() > MAX_SECRET_BYTES {
        return fail(format!("passphrase too long: at most {MAX_SECRET_BYTES} bytes"));
    }
    let mut secret = Zeroizing::new(String::with_capacity(MAX_SECRET_BYTES + 2));
    match std::str::from_utf8(&bytes) {
        Ok(text) => secret.push_str(text),
        Err(_) => return fail("the passphrase is not valid UTF-8 text"),
    }
    Ok(secret)
}

/// A passphrase as it was typed.
#[derive(Default)]
pub struct Typed {
    pub text: Zeroizing<String>,
    /// The characters in it that AltGr typed.
    pub alt_gr: Zeroizing<String>,
}

impl Typed {
    /// Remember what AltGr typed (once each; the buffer never grows, as with [`push_secret`]).
    pub fn heard(alt_gr: &mut String, key: &KeyEvent) {
        if let Some(c) = window::alt_gr(key).filter(|c| !alt_gr.contains(*c)) {
            push_secret(alt_gr, c.encode_utf8(&mut [0; 4]));
        }
    }

    /// As Chatty up to 0.3 heard it, and so saved it: on Windows it missed what
    /// AltGr types (@ on many keyboards, digits on some). None if it missed nothing.
    fn before(&self) -> Option<Zeroizing<String>> {
        let mut before = Zeroizing::new(String::with_capacity(self.text.len()));
        before.extend(self.text.chars().filter(|c| !self.alt_gr.contains(*c)));
        (before.len() < self.text.len()).then_some(before)
    }

    /// Open `store` with it, by `open`. If it was saved with characters missing, it is saved in full first.
    fn open<T>(
        &self,
        store: &KeyStore,
        open: impl Fn(&[u8]) -> std::result::Result<T, KeyStoreError>,
    ) -> std::result::Result<T, KeyStoreError> {
        let text = self.text.as_bytes();
        open(text).or_else(|wrong| match self.before() {
            Some(before) if store.reseal(before.as_bytes(), text).is_ok() => open(text),
            _ => Err(wrong),
        })
    }
}

/// Read a passphrase without showing it, at a terminal; from standard input otherwise (scripts).
fn read_secret(prompt: &str) -> Result<Typed> {
    if !std::io::stdin().is_terminal() {
        eprint!("{prompt}");
        let secret = read_secret_line(&mut std::io::stdin().lock());
        if secret.is_ok() {
            eprintln!();
        }
        return secret.map(|text| Typed { text, ..Typed::default() });
    }
    use crossterm::event::{read, Event, KeyCode, KeyEventKind, KeyModifiers};
    // The terminal stops showing what you type before you are asked, not just after.
    crossterm::terminal::enable_raw_mode()?;
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut secret = empty_secret();
    let mut alt_gr = empty_secret();
    let too_long = || fail(format!("passphrase too long: at most {MAX_SECRET_BYTES} bytes"));
    let result = loop {
        let event = read();
        if let Ok(Event::Key(key)) = &event {
            Typed::heard(&mut alt_gr, key);
        }
        match event {
            Ok(Event::Key(key)) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Enter => break Ok(()),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break Err(CliError::Interrupted),
                KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) && secret.is_empty() => {
                    break fail("stopped: no passphrase")
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => secret.clear(),
                KeyCode::Char(c) if window::alt_gr(&key).is_some() || !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    if !push_secret(&mut secret, c.encode_utf8(&mut [0; 4])) {
                        break too_long();
                    }
                }
                KeyCode::Backspace => {
                    secret.pop();
                }
                _ => {}
            },
            Ok(Event::Paste(text)) => {
                let text = Zeroizing::new(text); // the pasted copy is wiped too
                if !push_secret(&mut secret, &text) {
                    break too_long();
                }
            }
            Ok(_) => {}
            Err(e) => break Err(e.into()),
        }
    };
    let _ = crossterm::terminal::disable_raw_mode();
    eprintln!();
    result.map(|()| Typed { text: secret, alt_gr })
}

/// Code loaded into Chatty as it started (LD_PRELOAD and the like) could read
/// the passphrase as it is typed and the keys once unlocked. Say so and ask,
/// once per run, before unlocking anything.
fn check_startup_risks() -> Result<()> {
    ask_about(crate::integrity::startup_risks(), "Unlock your keys anyway?", "stopped: your keys stay locked")
}

fn ask_about(risks: Vec<String>, question: &str, stopped: &str) -> Result<()> {
    static ASKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if risks.is_empty() || ASKED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Ok(());
    }
    eprintln!("Warning: code from outside Chatty was loaded into it as it started. It could read your passphrase and keys:");
    for risk in &risks {
        eprintln!("  - {risk}");
    }
    eprintln!("If you did not set this up yourself, something on this computer may be spying on programs.");
    if confirm(question)? {
        Ok(())
    } else {
        fail(stopped)
    }
}

/// Every command that handles secrets starts here, so harden the process first.
fn ask_passphrase(confirm_it: bool) -> Result<Typed> {
    harden_process();
    check_startup_risks()?;
    let passphrase = read_secret("Passphrase: ")?;
    if confirm_it {
        if passphrase.text.chars().count() < MIN_PASSPHRASE {
            return fail(format!("use a passphrase of at least {MIN_PASSPHRASE} characters"));
        }
        if *read_secret("Repeat passphrase: ")?.text != *passphrase.text {
            return fail("passphrases do not match");
        }
    }
    Ok(passphrase)
}

/// Ask for the passphrase; needed before anything in the store is trusted.
///
/// `quiet` skips the rollback warning, for everyday commands that change or
/// list a little: setup and the commands that show your contact list,
/// identity or chat say it, and that is enough to stay informed.
fn unlock(store: &KeyStore, quiet: bool) -> Result<Arc<Identity>> {
    if !store.exists() {
        // say so before asking for a passphrase that cannot unlock anything
        return fail(format!("no Chatty identity in {}; run 'chatty setup' first", store.home.display()));
    }
    await_permission(store);
    let identity = ask_passphrase(false)?.open(store, |passphrase| store.unlock(passphrase));
    say_warnings(store);
    let identity = identity?;
    follow_permission(store)?;
    if !quiet {
        warn_if_unanchored(store);
    } else if !store.rollback_protected() {
        // Short, but never silent: these commands change who you trust.
        eprintln!("warning: rollback protection is off (no OS keyring found)");
    }
    Ok(identity)
}

/// What was found wrong with your files on the way, such as a key file others could read.
fn say_warnings(store: &KeyStore) {
    store.take_warnings().iter().for_each(|warning| eprintln!("warning: {warning}"));
}

/// In your Chatty home while you do not let Chatty look at other programs: the
/// signed setting can only be read once the store is unlocked, and nothing may
/// be looked at before. It only ever puts the checks off until then.
const NOT_WATCHING: &str = "not-watching";

fn await_permission(store: &KeyStore) {
    if store.home.join(NOT_WATCHING).exists() {
        crate::integrity::watch_others(false);
    }
}

/// Look at other programs for spy tools, and at devices, or do not, as your (unlocked) store says.
fn follow_permission(store: &KeyStore) -> Result<()> {
    let watch = store.watch()?;
    let note = store.home.join(NOT_WATCHING);
    if watch {
        let _ = std::fs::remove_file(&note);
    } else if !note.exists() {
        crate::keystore::write_private(&note, b"Chatty may not look at other programs (chatty guard watch on changes it).\n")?;
    }
    crate::integrity::watch_others(watch);
    let devices = store.devices()?;
    crate::hardware::watch(devices);
    if (watch || devices) && crate::integrity::watching() {
        if let Err(finding) = crate::integrity::check_now() {
            crate::integrity::tamper(finding);
        }
    }
    Ok(())
}

fn warn_if_unanchored(store: &KeyStore) {
    if let Some(warning) = unanchored(store) {
        eprintln!("{warning}");
    }
}

fn unanchored(store: &KeyStore) -> Option<String> {
    (!store.rollback_protected()).then(|| {
        format!(
            "warning: rollback protection is off (no OS keyring found). An old copy of store.json put back into {} \
             would not be noticed. It turns on by itself where one runs (on Linux: GNOME Keyring or KWallet, as on most desktops).",
            store.home.display()
        )
    })
}

fn confirm_safety_number(name: &str, key: &PublicIdentity, yes: bool) -> Result<()> {
    println!("safety number of {name}: {}", key.fingerprint());
    if !yes && !confirm(&format!("Have you compared this safety number with {name} in person or on a call?"))? {
        return fail("contact not added");
    }
    Ok(())
}

pub fn describe_relay(relay: &Relay) -> String {
    match &relay.fingerprint {
        None => format!("{relay} (certificate checked by your system's certificate authorities)"),
        Some(fingerprint) => format!("{relay} (certificate {})", format_fingerprint(fingerprint)),
    }
}

/// The command that saves `relay`, for people to copy.
pub fn relay_command(relay: &Relay) -> String {
    let pin = relay.fingerprint.as_ref().map(|f| format!(" --fingerprint {}", format_fingerprint(f))).unwrap_or_default();
    format!("chatty relay {} --port {}{pin}", relay.host, relay.port)
}

/// Read a relay allowlist: a JSON object of `{"username": "<hex public key>"}`.
pub fn load_members(path: &Path) -> Result<HashMap<String, PublicIdentity>> {
    let text = std::fs::read(path).map_err(|e| CliError::Message(format!("cannot read members file: {e}")))?;
    let data = crate::json::parse(&text).map_err(|e| CliError::Message(format!("cannot read members file: {e}")))?;
    let Some(entries) = data.as_object() else {
        return fail("members file must be a JSON object of username -> public key");
    };
    let mut members = HashMap::new();
    for (name, key) in entries {
        if !valid_username(name) {
            return fail(format!("members file: bad entry '{name}': username: invalid"));
        }
        let key = key
            .as_str()
            .ok_or_else(|| "expected a hex string".to_owned())
            .and_then(|hex| PublicIdentity::from_hex(hex).map_err(|e| e.to_string()))
            .map_err(|e| CliError::Message(format!("members file: bad entry '{name}': {e}")))?;
        members.insert(name.clone(), key);
    }
    Ok(members)
}

// --- argument types -----------------------------------------------------------------

/// A relay's name: a hostname or IP address, lowercased.
fn relay_name(text: &str) -> std::result::Result<String, String> {
    let name = text.to_lowercase();
    check_server_name("name", &name).map_err(|_| format!("'{text}' is not a hostname or IP address"))?;
    Ok(name)
}

/// A TCP port a relay listens on.
fn port_number(text: &str) -> std::result::Result<u16, String> {
    match text.parse::<u32>() {
        Ok(port) if (1..65536).contains(&port) => Ok(port as u16),
        _ => Err(format!("'{text}' is not a port number (1-65535)")),
    }
}

/// The port a relay listens on; 0 picks a free one.
fn listen_port(text: &str) -> std::result::Result<u16, String> {
    if text == "0" {
        Ok(0)
    } else {
        port_number(text)
    }
}

fn megabytes(text: &str) -> std::result::Result<u64, String> {
    match text.parse::<u64>() {
        Ok(mb) if mb >= 1 && text.chars().all(|c| c.is_ascii_digit()) && mb <= 1 << 20 => Ok(mb),
        _ => Err(format!("'{text}' is not a number of MB (1 or more)")),
    }
}

fn fingerprint_arg(text: &str) -> std::result::Result<[u8; 32], String> {
    parse_fingerprint(text)
}

// --- commands -----------------------------------------------------------------------

fn cmd_setup(store: &Arc<KeyStore>) -> Result<()> {
    if store.exists() {
        return fail(format!("you are already set up in {}. Start chatting with: chatty", store.home.display()));
    }
    if pages_fit() {
        return match first_run(store, None)? {
            Some(identity) => cmd_chat(&ChatArgs::default(), store, Some(identity)),
            None => Ok(()),
        };
    }
    println!("Welcome to Chatty! Three questions and you are ready.\n");
    println!("1/3  Your username: the name your friends see.");
    let username = ask_username()?;
    println!("\n2/3  Your passphrase: at least 8 characters. It locks your keys on this computer,");
    println!("     and Chatty asks for it each time you start. Nobody can recover it for you.");
    let identity = store.create(&username, ask_passphrase(true)?.text.as_bytes())?;
    warn_if_unanchored(store);
    println!("Created your identity in {}.\n", store.home.display());
    println!("3/3  Your relay: the small server you and your friends chat through. It passes");
    println!("     along messages it cannot read. One of you runs it; the others get there");
    println!("     with that friend's invite code.");
    let hosting_here = choose_relay(store)?;
    let code = Invite::new(&username, *identity.public(), store.relay()?).encode();
    println!("\nAll set. This is your invite code (it is not secret):");
    println!("{code}");
    println!("Your safety number, to compare with friends on a call: {}", identity.public().fingerprint());
    if store.relay()?.is_none() {
        println!(
            "To chat you need a relay: add the invite of a friend who runs one ('chatty add <code>'), or run one on this \
             computer ('chatty host')."
        );
        return Ok(());
    }
    if hosting_here {
        println!(
            "Send your invite code to your friends. Chatty runs your relay while it is open, and when a friend connects, \
             the chat asks you to let them in. (For a relay that runs on its own, use 'chatty serve'.)"
        );
    } else {
        println!("When you connect, the friend who runs the relay is asked to let you in.");
    }
    if !interactive() {
        println!("Start chatting with: chatty");
        return Ok(());
    }
    println!();
    cmd_chat(&ChatArgs::default(), store, Some(identity)) // unlocked already: no second passphrase
}

/// A person at a terminal with room for the full-screen pages.
fn pages_fit() -> bool {
    interactive() && std::env::var("TERM").as_deref() != Ok("dumb") && welcome::fits()
}

/// The first run's pages, or, with an `identity` already, those for what is
/// still missing. None: closed before the end.
fn first_run(store: &Arc<KeyStore>, identity: Option<Arc<Identity>>) -> Result<Option<Arc<Identity>>> {
    let known = identity.is_some();
    if !known {
        crate::integrity::watch_others(false); // not before you allow it
    }
    harden_process();
    check_startup_risks()?;
    let host = Arc::new(Pages { store: store.clone(), identity: Mutex::new(identity) });
    let allowed =
        Allowed { install: (!install::installed()).then_some(true), private: true, watch: known && store.watch().unwrap_or(false) };
    let login = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).ok();
    let end = welcome::first_run(host.clone(), allowed, suggested_username(login.as_deref()), known)?;
    let identity = host.identity.lock().unwrap().take();
    Ok(identity.filter(|_| end == End::Done))
}

/// What the full-screen pages lead to.
struct Pages {
    store: Arc<KeyStore>,
    identity: Mutex<Option<Arc<Identity>>>,
}

impl Pages {
    fn made(&self, you: Option<(String, Zeroizing<String>)>, allowed: Allowed, doing: &dyn Fn(&str)) -> Result<(Me, Vec<Trouble>)> {
        let store = &self.store;
        if let Some((name, passphrase)) = you {
            *self.identity.lock().unwrap() = Some(store.create(&name, passphrase.as_bytes())?);
        }
        if store.watch()? != allowed.watch {
            store.set_watch(allowed.watch)?;
        }
        if store.devices()? != allowed.watch {
            store.set_devices(allowed.watch)?; // the page asks about both at once
        }
        follow_permission(store)?;
        let mut troubles = Vec::new();
        if allowed.install == Some(true) && !install::installed() {
            doing("Installing Chatty");
            troubles.extend(install::install().err().map(|e| format!("Chatty could not install itself: {e}.")));
        }
        if allowed.private && store.direct()?.is_none() && tor_bundle::find().is_none() {
            doing("Getting Tor");
            let got = tor_bundle::get(&|percent| doing(&format!("Getting Tor from torproject.org: {percent}%")));
            troubles.extend(got.err().map(|e| format!("Chatty {e}.")));
        }
        let have_tor = tor_bundle::find().is_some();
        if allowed.private && have_tor && store.direct()?.is_none() {
            doing("Making your private address, through Tor");
            troubles.extend(make_inbox(store).err().map(|e| format!("Your private address could not be made: {e}.")));
        }
        let key = store.public_key()?;
        Ok((Me { key, code: own_invite(store, key)?.encode() }, troubles))
    }

    fn refusal(&self, invite: &Invite) -> std::result::Result<Option<String>, KeyStoreError> {
        let (name, own) = (&invite.username, self.store.snapshot()?);
        Ok(if *name == own.username || invite.key == own.public_key {
            Some("That is your own code. Send it to your friend, and paste theirs here.".into())
        } else if invite.inbox().is_none() {
            Some(format!("{name}'s Chatty goes through a relay. Ask them to run 'chatty direct on', and to send you the new code."))
        } else {
            match own.contacts.get(name) {
                Some(key) if *key != invite.key => {
                    Some(format!("You have another {name} already, with a different key. If this one is right, remove the old one first."))
                }
                _ => None,
            }
        })
    }
}

impl welcome::Host for Pages {
    fn name(&self, typed: &str) -> std::result::Result<String, String> {
        suggested_username(Some(typed)).ok_or_else(|| "Use letters a to z, digits and _.".into())
    }

    fn make(
        &self,
        you: Option<(String, Zeroizing<String>)>,
        allowed: Allowed,
        doing: &dyn Fn(&str),
    ) -> std::result::Result<(Me, Vec<Trouble>), Trouble> {
        self.made(you, allowed, doing).map_err(|e| format!("{e}."))
    }

    fn check(&self, invite: &Invite) -> std::result::Result<(), Trouble> {
        self.refusal(invite).map_err(|e| e.to_string())?.map_or(Ok(()), Err)
    }

    fn add(&self, invite: &Invite) -> std::result::Result<(), Trouble> {
        welcome::Host::check(self, invite)?;
        self.store.add_contact(&invite.username, invite.key).map_err(|e| e.to_string())?;
        self.store.set_inbox(&invite.username, invite.inbox().cloned()).map_err(|e| e.to_string())
    }

    fn copy(&self, code: &str) -> bool {
        install::copy(code)
    }

    fn unlock(&self, passphrase: Typed) -> std::result::Result<(), Trouble> {
        let identity = passphrase.open(&self.store, |passphrase| self.store.unlock(passphrase)).map_err(|e| e.to_string())?;
        *self.identity.lock().unwrap() = Some(identity);
        Ok(())
    }
}

/// Unlock on a full-screen page. None: closed instead.
fn unlock_page(store: &Arc<KeyStore>) -> Result<Option<Arc<Identity>>> {
    await_permission(store);
    harden_process();
    check_startup_risks()?;
    let host = Arc::new(Pages { store: store.clone(), identity: Mutex::new(None) });
    if welcome::unlock(host.clone())? == End::Left {
        return Ok(None);
    }
    let identity = host.identity.lock().unwrap().take();
    follow_permission(store)?;
    Ok(identity)
}

/// Get a relay: from a friend's invite (adding that friend), or by running one here.
/// Returns whether this computer is now the relay. `store` must be unlocked.
fn choose_relay(store: &Arc<KeyStore>) -> Result<bool> {
    if let Some(invite) = ask_invite() {
        let added = verify_invite(&invite, false).and_then(|()| add_invited(store, &invite, true));
        if let Err(CliError::Message(e)) = added {
            println!("{e}. You can add them later with: chatty add <code>");
        }
    }
    if store.relay()?.is_some() || !ask_to_host() {
        return Ok(false);
    }
    match host_relay(store, DEFAULT_PORT, None) {
        Ok((_, address)) => {
            close_port(address, DEFAULT_PORT); // the chat opens it again when its relay starts
            Ok(true)
        }
        Err(CliError::Message(e)) => {
            // your identity is made: finish, and say how to go on
            println!("{e}. Or try again later: chatty host");
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

fn ask_to_host() -> bool {
    println!("\nNo invite code? Then you can be the one who runs the relay, on this computer.");
    println!("Friends can chat while it runs (while Chatty is open here).");
    match confirm("Will you run the relay on this computer? (Chatty finds your address and sets it up)") {
        Ok(yes) => yes,
        Err(_) => {
            println!(); // input ended: finish without one
            false
        }
    }
}

/// Make this computer the relay: find its public address (opening the port on
/// the router if it lets us), make the relay's certificate, and save the relay,
/// so that your invite carries it. `store` must be unlocked. Returns what was
/// found too: the port is open now, for the caller to keep open, or to close.
fn host_relay(store: &KeyStore, port: u16, directory: Option<&Path>) -> Result<(Relay, Address)> {
    println!("Looking for your address: asking your router (UPnP), then a 'what is my IP' service...");
    let address = hosting::find_address(port);
    show_address(&address, port);
    let Some(public) = address.public.clone() else {
        return fail("could not find this computer's address. Give it yourself: chatty serve --name ADDRESS");
    };
    harden_process(); // before the relay's private key is made
    if directory.is_none() {
        make_private_dir(&store.home)?;
    }
    let directory = directory.map(Path::to_owned).unwrap_or_else(|| store.home.join("relay"));
    let (cert, _) = ensure_certificate(&directory, &public)?;
    let relay = Relay::new(&public, port, Some(certificate_fingerprint(&cert)?)).map_err(CliError::Message)?;
    store.set_relay(Some(relay.clone()))?;
    println!("Your relay: {}. Your invite code now includes it.", describe_relay(&relay));
    Ok((relay, address))
}

/// Close the port, if the router opened it for good, and say so if that fails.
/// Asks the router, so it blocks for a moment.
fn close_port(address: Address, port: u16) {
    if let Err(e) = hosting::close_port(&address, port) {
        println!("Your router still forwards port {port} to this computer: {e}. You can remove it in your router's settings.");
    }
}

/// Make a Tor onion service in `directory` (or find the one you had: its keys
/// are kept), and a certificate for its address. Tor runs only for a moment.
fn make_onion(directory: &Path, port: u16) -> Result<Relay> {
    prepare_relay_directory(directory)?; // before Tor writes anything there
    let service = tor::OnionService::start(directory, port, port, false, logging::silent()).map_err(CliError::Message)?;
    let address = service.address.clone();
    drop(service);
    let (cert, _) = ensure_certificate(directory, &address)?;
    Relay::new(&address, port, Some(certificate_fingerprint(&cert)?)).map_err(CliError::Message)
}

/// Make this computer the relay, as a Tor onion service: friends reach it at
/// a `.onion` address through Tor, so it has no IP address to learn, and
/// nothing is opened on the router. `store` must be unlocked.
fn host_onion_relay(store: &KeyStore, port: u16, directory: Option<&Path>) -> Result<Relay> {
    harden_process(); // before the relay's private keys are made
    if directory.is_none() {
        make_private_dir(&store.home)?;
    }
    let directory = directory.map(Path::to_owned).unwrap_or_else(|| store.home.join("relay"));
    println!("Setting up your relay as a Tor onion service (Tor runs for a moment to make its address)...");
    let relay = make_onion(&directory, port)?;
    store.set_relay(Some(relay.clone()))?;
    println!("Your relay: {}. Your invite code now includes it.", describe_relay(&relay));
    println!(
        "It has no IP address: nobody with your invite code learns yours, and nothing is opened on your router. \
         Friends reach it through Tor, so they need Tor too ('chatty tor on')."
    );
    Ok(relay)
}

fn show_address(address: &Address, port: u16) {
    if address.forwarded {
        println!("Your router now forwards port {port} to this computer ({}).", address.local.as_deref().unwrap_or("?"));
    }
    for note in &address.notes {
        // Notes can quote what a device on the local network answered:
        // filtered where they are made, and again here, before the terminal.
        println!("{}", protocol::printable(note, 1000));
    }
    if let Some(public) = &address.public {
        println!("Friends reach you at {public}, port {port}.");
    }
}

/// Your saved relay, if it is the relay on this computer (its certificate is in `directory`).
fn own_relay(store: &KeyStore, directory: &Path) -> Result<Option<Relay>> {
    let Some(relay) = store.relay()? else { return Ok(None) };
    let Some(pin) = &relay.fingerprint else { return Ok(None) };
    Ok(holds_certificate(directory, &relay.host, pin)?.then_some(relay))
}

fn cmd_host(port: u16, onion: bool, store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?;
    let before = store.relay()?;
    let relay = if onion {
        host_onion_relay(store, port, None)?
    } else {
        let (relay, address) = host_relay(store, port, None)?;
        close_port(address, port); // the relay opens it again when it starts
        relay
    };
    if let Some(before) = before.filter(|b| *b != relay) {
        println!(
            "It replaces your relay before, {}: friends who chat there need your new invite, or: {}",
            describe_relay(&before),
            relay_command(&relay)
        );
    }
    println!("Your invite, with this relay (send it to friends, then compare safety numbers):");
    println!("{}", Invite::new(&store.username()?, *identity.public(), store.relay()?).encode());
    println!(
        "Now run 'chatty': it runs your relay while it is open, and you chat in it. (Or 'chatty serve' for a relay that runs on its own.)"
    );
    Ok(())
}

fn ask_invite() -> Option<Invite> {
    loop {
        match ask("If a friend sent you an invite code, paste it here (or just press Enter): ") {
            Ok(code) if code.is_empty() => return None,
            Ok(code) => match Invite::decode(&code) {
                Ok(invite) => return Some(invite),
                Err(e) => println!("{e}. Try again."),
            },
            Err(_) => {
                println!(); // input ended: your identity exists, so finish as if no code was given
                return None;
            }
        }
    }
}

fn ask_username() -> Result<String> {
    let suggested = suggested_username(std::env::var("USER").or_else(|_| std::env::var("USERNAME")).ok().as_deref());
    loop {
        let typed = match &suggested {
            Some(name) => match ask(&format!("Pick a username (1-32 of a-z, 0-9, _), or press Enter for {name}: "))? {
                typed if typed.is_empty() => name.clone(),
                typed => typed,
            },
            None => ask("Pick a username (1-32 of a-z, 0-9, _): ")?,
        };
        match username_from(&typed) {
            Ok(name) => return Ok(name),
            Err(e) => println!("{e}."),
        }
    }
}

/// A username made from your login name on this computer, if one can be:
/// lowercase, accented Latin letters as their plain letter (š as s), anything
/// else but a-z, 0-9 and _ as _. None for a name with nothing usable in it.
/// Only a suggestion: you see it, and can type another.
pub fn suggested_username(login: Option<&str>) -> Option<String> {
    let name: String = login?
        .chars()
        .flat_map(char::to_lowercase)
        .filter_map(plain_letter)
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '_' })
        .take(protocol::MAX_USERNAME)
        .collect();
    let name = name.trim_matches('_').to_owned();
    (valid_username(&name) && name != "root").then_some(name)
}

/// The plain letter of a common accented Latin letter; other characters as they are, except combining marks (dropped).
fn plain_letter(c: char) -> Option<char> {
    const ACCENTED: [(&str, char); 19] = [
        ("àáâãäåāăą", 'a'),
        ("çćĉċč", 'c'),
        ("ďđ", 'd'),
        ("èéêëēĕėęě", 'e'),
        ("ĝğġģ", 'g'),
        ("ĥħ", 'h'),
        ("ìíîïĩīĭįı", 'i'),
        ("ĵ", 'j'),
        ("ķ", 'k'),
        ("ĺļľŀł", 'l'),
        ("ñńņňŉ", 'n'),
        ("òóôõöøōŏő", 'o'),
        ("ŕŗř", 'r'),
        ("śŝşšß", 's'),
        ("ţťŧ", 't'),
        ("ùúûüũūŭůűų", 'u'),
        ("ŵ", 'w'),
        ("ýÿŷ", 'y'),
        ("źżž", 'z'),
    ];
    if ('\u{300}'..='\u{36f}').contains(&c) {
        return None; // a combining accent, as in a decomposed "s" + "ˇ"
    }
    Some(ACCENTED.iter().find(|(letters, _)| letters.contains(c)).map_or(c, |(_, plain)| *plain))
}

/// Your username as you typed it at setup, in lowercase (and you are told so).
/// Only ASCII capitals are lowered: other characters never turn into a name you did not type.
pub fn username_from(typed: &str) -> Result<String> {
    let name = if typed.is_ascii() { typed.to_ascii_lowercase() } else { typed.to_owned() };
    if !valid_username(&name) {
        return fail(format!(
            "'{typed}' does not work as a username. Use 1 to 32 letters a-z, digits 0-9 and _ (no spaces, no accented letters)"
        ));
    }
    if name != typed {
        println!("Usernames are lowercase: using {name}");
    }
    Ok(name)
}

/// Your invite: with your inbox in relay-free mode, else with your relay.
fn own_invite(store: &KeyStore, key: PublicIdentity) -> std::result::Result<Invite, KeyStoreError> {
    let snapshot = store.snapshot()?;
    Ok(match &snapshot.direct {
        Some(inbox) => Invite::with_inbox(&snapshot.username, key, inbox.clone()),
        None => Invite::new(&snapshot.username, key, snapshot.relay.clone()),
    })
}

fn cmd_invite(store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?; // the key you really hold, not what a file claims
    println!("{}", own_invite(store, *identity.public())?.encode());
    println!(
        "Send this line to your friends: they add you with 'chatty add <code>'. It is not secret. Then compare your \
         safety number, {}, on a call or in person.",
        identity.public().fingerprint()
    );
    Ok(())
}

fn cmd_add(code: &str, yes: bool, store: &Arc<KeyStore>) -> Result<()> {
    let invite = Invite::decode(code)?;
    verify_invite(&invite, yes)?;
    unlock(store, true)?;
    add_invited(store, &invite, !yes)
}

fn verify_invite(invite: &Invite, yes: bool) -> Result<()> {
    if let Some(relay) = invite.relay() {
        println!("{} chats on relay {}", invite.username, describe_relay(relay));
    }
    if let Some(inbox) = invite.inbox() {
        println!("{} chats without a relay, over Tor. Their inbox: {}", invite.username, describe_relay(inbox));
    }
    confirm_safety_number(&invite.username, &invite.key, yes)
}

/// Add a verified invite's contact, and learn its relay if you have none, or
/// its inbox.
fn add_invited(store: &KeyStore, invite: &Invite, ask_first: bool) -> Result<()> {
    store.add_contact(&invite.username, invite.key)?;
    println!("Added {}.", invite.username);
    if let Some(inbox) = invite.inbox() {
        return save_inbox(store, &invite.username, inbox, ask_first);
    }
    let (Some(relay), current) = (invite.relay(), store.relay()?) else { return Ok(()) };
    if Some(relay) == current.as_ref() {
        return Ok(());
    }
    if let Some(current) = current {
        println!("Your relay is {}.", describe_relay(&current));
        let switch = ask_first && confirm(&format!("Switch to {}'s relay, {}?", invite.username, describe_relay(relay)))?;
        if !switch {
            println!("Kept your relay. To switch later: {}", relay_command(relay));
            return Ok(());
        }
    }
    store.set_relay(Some(relay.clone()))?;
    println!("Your relay is now {}.", describe_relay(relay));
    tor_hint(store, relay)
}

/// Save a contact's inbox, asking before replacing a different one.
fn save_inbox(store: &KeyStore, name: &str, inbox: &Relay, ask_first: bool) -> Result<()> {
    match store.inbox(name)? {
        Some(current) if current == *inbox => {}
        Some(current) => {
            println!("{name}'s inbox was {}.", describe_relay(&current));
            if !(ask_first && confirm(&format!("Replace it with {}?", describe_relay(inbox)))?) {
                println!("Kept {name}'s inbox. To take the new one, add their invite code again: chatty add <code>");
                return Ok(());
            }
            store.set_inbox(name, Some(inbox.clone()))?;
            println!("{name}'s inbox is now {}.", describe_relay(inbox));
        }
        None => {
            store.set_inbox(name, Some(inbox.clone()))?;
            println!("Saved {name}'s inbox.");
        }
    }
    if store.direct()?.is_none() {
        println!("{name} chats without a relay, over Tor: you can write to them once you do too ('chatty direct on').");
    }
    Ok(())
}

/// An onion relay can only be reached through Tor: say how, if Tor is off.
fn tor_hint(store: &KeyStore, relay: &Relay) -> Result<()> {
    if tor::is_onion(&relay.host) && store.tor()?.is_none() {
        println!("It is a Tor onion service: only Tor reaches it. Install Tor, then run 'chatty tor on'.");
    }
    Ok(())
}

fn cmd_relay(args: &RelayArgs, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, true)?;
    let Some(host) = &args.host else {
        match store.relay()? {
            None => println!("No relay saved yet. Add a friend's invite with 'chatty add <code>', or set one with 'chatty relay HOST'."),
            Some(relay) => println!("relay: {}", describe_relay(&relay)),
        }
        return Ok(());
    };
    let relay = Relay::new(host, args.port, args.fingerprint).map_err(CliError::Message)?;
    store.set_relay(Some(relay.clone()))?;
    println!("Your relay is now {}.", describe_relay(&relay));
    tor_hint(store, &relay)
}

fn cmd_remove_contact(name: &str, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, false)?;
    store.remove_contact(name)?;
    println!("Removed {name}.");
    Ok(())
}

fn cmd_contacts(store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, false)?;
    let contacts = store.contacts()?;
    if contacts.is_empty() {
        println!("No contacts yet. Add a friend from their invite code: chatty add <code>");
    }
    for (name, key) in contacts {
        println!("{name:<16} {}", key.fingerprint());
    }
    Ok(())
}

fn cmd_reanchor(store: &Arc<KeyStore>) -> Result<()> {
    println!("This makes Chatty trust the store.json now in {} as your newest", store.home.display());
    println!("contact list, for example after you restored it from a backup yourself.");
    println!("If you did not restore it, someone may have put back an old copy: say no.");
    if !confirm("Trust the contacts and groups in this file?")? {
        return fail("nothing changed");
    }
    let trusted = ask_passphrase(false)?.open(store, |passphrase| store.reanchor(passphrase));
    say_warnings(store);
    trusted?;
    warn_if_unanchored(store);
    let contacts: Vec<String> = store.contacts()?.into_keys().collect();
    let contacts = if contacts.is_empty() { "none".to_owned() } else { contacts.join(", ") };
    println!("store.json is trusted again. Contacts: {contacts}. Check them with: chatty contacts");
    Ok(())
}

fn cmd_group(action: &Option<GroupAction>, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, true)?;
    match action {
        Some(GroupAction::Create { name, members }) => {
            store.create_group(name, members)?;
            println!("Created group {name}.");
        }
        Some(GroupAction::Add { name, member }) => {
            store.add_group_member(name, member)?;
            println!("Added {member} to {name}.");
        }
        None => {
            let groups = store.groups()?;
            if groups.is_empty() {
                println!("No groups yet. Create one with: chatty group create <name> <members...>");
            }
            for (name, members) in groups {
                println!("{name}: {}", members.join(", "));
            }
        }
    }
    Ok(())
}

// --- the relay ----------------------------------------------------------------------

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

fn cmd_serve(args: &ServeArgs, store: &Arc<KeyStore>) -> Result<()> {
    let log = logging::stderr(if args.verbose { Level::Debug } else { Level::Info });
    let mut args = args.clone();
    let (members, operator): (Arc<dyn Contacts>, Option<Arc<KeyStore>>) = match &args.members {
        Some(path) => (Arc::new(load_members(path)?), None),
        None => {
            if !store.exists() {
                return fail(format!(
                    "no Chatty identity in {}, so there is no contact list to admit. Run 'chatty setup' first (then you and \
                     your contacts may use the relay), or pass --members FILE",
                    store.home.display()
                ));
            }
            unlock(store, false)?;
            (Arc::new(LiveMembers { store: store.clone(), log: log.clone() }), Some(store.clone()))
        }
    };
    let mut address = None;
    if args.name.is_none() {
        address = serve_here(&mut args, operator.as_deref())?;
    }
    let port = args.port.unwrap_or(DEFAULT_PORT);
    let (tls, fingerprint) = relay_tls(&args, store)?;
    let name = args.name.clone().expect("found above");
    let access = match &args.members {
        None => "for you and your contacts (checked at every login, so 'chatty add' takes effect at once)".to_owned(),
        Some(path) => format!("for {} members from {}", load_members(path)?.len(), path.display()),
    };
    // An onion relay is reached only through its Tor: it listens on this computer alone.
    let onion = tor::is_onion(&name);
    let listen = if onion { "127.0.0.1".to_owned() } else { args.host.clone() };
    let directory = args.dir.clone().unwrap_or_else(|| store.home.join("relay"));
    runtime()?.block_on(async move {
        let mut config = RelayConfig::new(&name, Some(tls), log.clone());
        config.members = Some(members);
        let mut server = RelayServer::start(config, &listen, port).await.map_err(|e| CliError::Message(e.to_string()))?;
        let _service = match onion {
            true => Some(start_onion_service(&mut server, &directory, &name, port, log.clone()).await?),
            false => None,
        };
        let renewing = address.clone().filter(|a| a.lease > 0).map(|a| tokio::spawn(keep_forwarding(a, port, log.clone())));
        println!("Chatty relay {name} on {listen}:{}, TLS, {access}", server.port());
        announce(&Relay::new(&name, server.port(), fingerprint).map_err(CliError::Message)?, operator.as_deref())?;
        if let Some(operator) = &operator {
            operator.drop_private_key(); // from now on the relay only checks the contact list
        }
        asked_to_stop().await;
        println!("\nRelay stopped.");
        if let Some(renewing) = renewing {
            renewing.abort();
        }
        server.stop().await;
        if let Some(address) = address {
            let _ = tokio::task::spawn_blocking(move || close_port(address, port)).await;
        }
        Ok(())
    })
}

/// Wait for Ctrl-C, or for the system to end the program (as when a service is stopped).
async fn asked_to_stop() {
    #[cfg(unix)]
    if let Ok(mut ended) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = ended.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Without `--name`: serve as your saved relay on this computer, or set one up now.
///
/// Each time, the router is asked again to forward the port (routers forget
/// that when they restart), and a changed public address is saved and told.
/// Returns what was found, for renewing the port forwarding, and ending it.
fn serve_here(args: &mut ServeArgs, operator: Option<&KeyStore>) -> Result<Option<Address>> {
    let Some(operator) = operator.filter(|_| args.tls_cert.is_none()) else {
        return fail("give the address friends connect to with --name (only your own relay, with its own certificate, is found by itself)");
    };
    let directory = args.dir.clone().unwrap_or_else(|| operator.home.join("relay"));
    let relay = match own_relay(operator, &directory) {
        Err(_) if args.onion => None, // whatever is wrong with its certificate: it gets a new one
        relay => relay?,
    };
    // Never go from an onion address to an IP address by accident.
    let was_onion = operator.relay()?.is_some_and(|saved| tor::is_onion(&saved.host)) && directory.join("onion").exists();
    if relay.is_none() && was_onion && !args.onion {
        return fail(
            "your saved relay is an onion service, but its certificate is not in the relay's directory. To set it up again there, add \
             --onion (friends then need your new invite code). To run a relay at your IP address instead: chatty host",
        );
    }
    let set_up = match &relay {
        None => true,
        Some(relay) => args.onion && !tor::is_onion(&relay.host),
    };
    if set_up {
        let port = args.port.or(relay.as_ref().map(|r| r.port)).unwrap_or(DEFAULT_PORT);
        let (relay, address) = if args.onion {
            (host_onion_relay(operator, port, args.dir.as_deref())?, None)
        } else {
            let (relay, address) = host_relay(operator, port, args.dir.as_deref())?;
            (relay, Some(address))
        };
        args.name = Some(relay.host);
        args.port = Some(relay.port);
        return Ok(address);
    }
    let relay = relay.expect("set up above");
    if tor::is_onion(&relay.host) {
        // reached through Tor: no address to find, nothing to open on the router
        args.name = Some(relay.host.clone());
        args.port = Some(args.port.unwrap_or(relay.port));
        return Ok(None);
    }
    let port = args.port.unwrap_or(relay.port);
    args.port = Some(port);
    let (name, address) = recheck_address(operator, &relay, port)?;
    args.name = Some(name);
    Ok(Some(address))
}

/// Whether `relay`'s address is one 'chatty host' found (an IP address on the
/// network), not a name given with 'chatty serve --name' (a domain, or this computer).
fn found_by_itself(relay: &Relay) -> bool {
    relay.host.parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback())
}

/// Open the port on the router again (routers forget), and follow a changed
/// public address, but only ask about one that nothing vouches for. Returns
/// the relay's name now, and what was found.
fn recheck_address(store: &KeyStore, relay: &Relay, port: u16) -> Result<(String, Address)> {
    println!("Checking your address: asking your router (UPnP), then a 'what is my IP' service...");
    let address = hosting::find_address(port);
    show_address(&address, port);
    let name = follow_address(store, relay, port, &address, |question| interactive() && confirm(question).unwrap_or(false))?;
    Ok((name, address))
}

/// Save a changed public address, and return the relay's name now. Anything on
/// your network can answer as the router, so an address that only the router
/// told (or that the web service contradicts) is saved only if you `agree`.
fn follow_address(store: &KeyStore, relay: &Relay, port: u16, address: &Address, agree: impl Fn(&str) -> bool) -> Result<String> {
    if let Some(public) = address.public.clone() {
        if public != relay.host && Some(&public) != address.local.as_ref() {
            let question = format!(
                "Your saved address is {}. The new one, {public}, could not be checked: something on your network may have made it up. Use it?",
                relay.host
            );
            if !address.confirmed && !agree(&question) {
                println!("Keeping your saved address, {}. If it has changed, friends cannot reach you: run 'chatty host'.", relay.host);
                return Ok(relay.host.clone());
            }
            let moved = Relay::new(&public, port, relay.fingerprint).map_err(CliError::Message)?;
            store.set_relay(Some(moved.clone()))?;
            println!("Your public address changed from {} to {public}. Friends must set it: {}", relay.host, relay_command(&moved));
            return Ok(public);
        }
    }
    Ok(relay.host.clone())
}

/// The relay's TLS configuration, and the fingerprint friends pin (None: nothing to pin).
fn relay_tls(args: &ServeArgs, store: &KeyStore) -> Result<(Arc<rustls::ServerConfig>, Option<[u8; 32]>)> {
    match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => {
            harden_process(); // the relay's private key is a secret too
            return Ok((server_config(cert, key)?, None)); // checked by certificate authorities
        }
        (None, None) => {}
        _ => return fail("--tls-cert and --tls-key must be given together"),
    }
    harden_process(); // before the relay's private key is made or read
    if args.dir.is_none() {
        make_private_dir(&store.home)?;
    }
    let directory = args.dir.clone().unwrap_or_else(|| store.home.join("relay"));
    let (cert, key) = ensure_certificate(&directory, args.name.as_deref().expect("named"))?;
    Ok((server_config(&cert, &key)?, Some(certificate_fingerprint(&cert)?)))
}

/// Ask the router again, before the port forwarding it made runs out.
async fn keep_forwarding(address: Address, port: u16, log: Log) {
    let (Some(gateway), Some(local)) = (address.gateway.clone(), address.local.clone()) else { return };
    loop {
        tokio::time::sleep(Duration::from_secs(u64::from(address.lease / 2).max(60))).await;
        let (gateway, local) = (gateway.clone(), local.clone());
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || gateway.forward(port, &local)).await {
            log(Level::Warning, &format!("could not renew the port forwarding on your router: {e}"));
        }
    }
}

/// Tell the operator how friends use this relay; make it theirs if they have none.
fn announce(relay: &Relay, operator: Option<&KeyStore>) -> Result<()> {
    if let Some(fingerprint) = &relay.fingerprint {
        println!("Certificate fingerprint: {}", format_fingerprint(fingerprint));
    }
    println!("Friends can set this relay with: {}", relay_command(relay));
    let Some(operator) = operator else { return Ok(()) };
    match operator.relay()? {
        None => {
            operator.set_relay(Some(relay.clone()))?;
            println!("Saved as your relay: 'chatty' chats on it and 'chatty invite' includes it.");
        }
        Some(current) if current != *relay => {
            println!("Your own relay stays {}; to change it: {}", describe_relay(&current), relay_command(relay));
        }
        Some(_) => {}
    }
    println!("Your invite, with this relay (send it to friends, then compare safety numbers):");
    println!("{}", Invite::new(&operator.username()?, operator.public_key()?, Some(relay.clone())).encode());
    Ok(())
}

/// Put `server` behind its Tor onion service `name`, whose keys are in `directory`.
async fn start_onion_service(server: &mut RelayServer, directory: &Path, name: &str, port: u16, log: Log) -> Result<tor::OnionService> {
    let tor_port = server.accept_from_tor().await?;
    run_onion_service(directory, name, port, tor_port, false, log).await
}

/// Start a Tor of Chatty's own for the onion service `name`, whose keys are in
/// `directory`, sending connections to `tor_port` (with `socks`, for reaching others too).
async fn run_onion_service(directory: &Path, name: &str, port: u16, tor_port: u16, socks: bool, log: Log) -> Result<tor::OnionService> {
    let owned = directory.to_owned();
    let service = tokio::task::spawn_blocking(move || tor::OnionService::start(&owned, port, tor_port, socks, log))
        .await
        .map_err(|e| CliError::Message(e.to_string()))?
        .map_err(CliError::Message)?;
    if service.address != name {
        let again = if socks { "chatty direct off, then chatty direct on" } else { "chatty host --onion" };
        return fail(format!(
            "the onion service's keys are for {}, not {name}; did they change? Set it up again: {again}",
            service.address
        ));
    }
    Ok(service)
}

/// Your relay, running in this chat, and its onion service if it is one.
type RelayHere = (RelayServer, Option<tor::OnionService>);

/// Run your relay inside the chat, for you and your contacts, as 'chatty serve' would.
/// None if one runs already (say, 'chatty serve' in another terminal): the chat uses that one.
async fn start_relay_here(store: &Arc<KeyStore>, relay: &Relay, on_refused: Option<OnRefused>, log: Log) -> Result<Option<RelayHere>> {
    harden_process(); // before the relay's private key is read
    let directory = store.home.join("relay");
    let (cert, key) = ensure_certificate(&directory, &relay.host)?;
    if Some(certificate_fingerprint(&cert)?) != relay.fingerprint {
        return fail("the relay certificate in your Chatty home is not the one your relay uses");
    }
    let mut config = RelayConfig::new(&relay.host, Some(server_config(&cert, &key)?), log.clone());
    config.members = Some(Arc::new(LiveMembers { store: store.clone(), log: log.clone() }));
    config.on_refused = on_refused;
    // An onion relay is reached only through its Tor: it listens on this computer alone.
    let onion = tor::is_onion(&relay.host);
    match RelayServer::start(config, if onion { "127.0.0.1" } else { "0.0.0.0" }, relay.port).await {
        Ok(mut server) if onion => {
            let service = start_onion_service(&mut server, &directory, &relay.host, relay.port, log).await;
            match service {
                Ok(service) => Ok(Some((server, Some(service)))),
                Err(e) => {
                    server.stop().await;
                    Err(e)
                }
            }
        }
        Ok(server) => Ok(Some((server, None))),
        Err(e) => {
            println!(
                "Your relay is not started here: port {} is in use ({e}). If 'chatty serve' runs on this computer, the chat uses that one.",
                relay.port
            );
            Ok(None)
        }
    }
}

/// Your relay, running in this chat: who asks to join it, and its warnings.
///
/// A friend who is not your contact yet is turned away by your relay, which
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
pub struct RelayNotices {
    /// username -> the key they proved, oldest first.
    pub requests: Arc<Mutex<Vec<(String, PublicIdentity)>>>,
    screen: Arc<dyn Screen>,
    /// Requests: notice -> when it was last shown.
    shown: Mutex<Vec<(String, Instant)>>,
    /// Warnings: the same.
    warned: Mutex<Vec<(String, Instant)>>,
}

impl RelayNotices {
    pub const REPEAT_AFTER: Duration = Duration::from_secs(60);
    pub const MOST_PER_MINUTE: usize = 5;
    pub const MOST_REQUESTS: usize = 200;

    pub fn new(screen: Arc<dyn Screen>) -> RelayNotices {
        RelayNotices { requests: Arc::default(), screen, shown: Mutex::default(), warned: Mutex::default() }
    }

    /// Your relay turned `username` away: not one of your contacts.
    pub fn knock(&self, username: &str, key: PublicIdentity) {
        {
            let mut requests = self.requests.lock().unwrap();
            requests.retain(|(name, _)| name != username);
            requests.push((username.to_owned(), key)); // the latest key they came with
            let extra = requests.len().saturating_sub(Self::MOST_REQUESTS);
            requests.drain(..extra);
        }
        let text = format!("{username} asks to join your relay. Call them, compare safety numbers, and let them in: /accept {username}");
        self.tell(&self.shown, &text, "more people ask to join your relay; not all are shown. /accept lists them");
    }

    /// A record of the relay's log: who comes and goes is the relay's business, not yours.
    pub fn log(&self, level: Level, text: &str) {
        if level < Level::Warning {
            return;
        }
        let text = format!("your relay: {text}");
        let text = if level < Level::Error { text } else { format!("WARNING: {text}") };
        self.tell(&self.warned, &text, "your relay has more warnings; not all are shown");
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

// --- chatting -----------------------------------------------------------------------

/// The store's contacts, re-read on every access.
///
/// A chat can run for hours: removing or re-keying a compromised contact in
/// another terminal must take effect in it at once, not after a restart.
/// Fails closed: a store that cannot be trusted has no contacts. (One that only
/// cannot be read just now has those it had, see [`KeyStore::snapshot`].)
pub struct LiveContacts(pub Arc<KeyStore>);

impl Contacts for LiveContacts {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        self.0.contact(name).ok().flatten()
    }
}

/// A relay's allowlist: its operator and the operator's verified contacts,
/// re-read at every login, so adding or removing a friend takes effect at once.
///
/// Fails closed: while the store cannot be trusted (tampered with, rolled back,
/// missing), nobody is admitted, the operator included, and the reason is
/// logged. The relay keeps running so that a fixed store (or 'chatty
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

fn clock() -> String {
    crate::logging::local_time().strftime("%H:%M").to_string()
}

pub struct TerminalListener {
    screen: Arc<dyn Screen>,
    store: Arc<KeyStore>,
    clock: fn() -> String,
}

impl TerminalListener {
    pub fn new(screen: Arc<dyn Screen>, store: Arc<KeyStore>) -> TerminalListener {
        TerminalListener { screen, store, clock }
    }

    /// The group label to show, and the chat the line goes to.
    fn place(&self, sender: &str, group: Option<&str>) -> (Vec<(Style, String)>, String) {
        let Some(group) = group else { return (vec![], chat_key(sender, false)) };
        // The sender picks the label, so confirm it against *your* groups.
        let members = self.store.group(group).ok().flatten().unwrap_or_default();
        if members.iter().any(|m| m == sender) {
            return (vec![(Style::Group, format!("[{group}] "))], chat_key(group, true));
        }
        // Not your group: it goes to the sender's own chat, with the label marked.
        (vec![(Style::Warning, format!("[{group} (unconfirmed)] "))], chat_key(sender, false))
    }

    fn line(&self, sender: &str, group: Option<&str>, style: Style, text: String) -> Line {
        let (place, chat) = self.place(sender, group);
        let mut parts = vec![(Style::Time, format!("[{}] ", (self.clock)()))];
        parts.extend(place);
        parts.push((Style::Sender, sender.to_owned()));
        parts.push((style, text));
        Line::new(parts).in_chat(chat, true)
    }
}

impl Listener for TerminalListener {
    fn on_message(&self, sender: &str, text: &str, group: Option<&str>) {
        self.screen.show(self.line(sender, group, Style::Plain, format!(": {text}")));
    }

    fn on_notice(&self, text: &str) {
        self.screen.show(notice(text));
    }

    fn on_file(&self, sender: &str, name: &str, size: u64, path: &Path, group: Option<&str>) {
        self.screen.show(self.line(sender, group, Style::File, format!(" {}", file_saved(name, size, path))));
    }
}

/// What the chat shell needs from the client: sending (a stand-in in tests).
pub trait Messenger: Send + Sync {
    fn send<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>>;
    fn send_file(
        &self,
        conversation: Conversation,
        file: OutgoingFile,
        progress: Box<dyn FnMut(&FilePart) + Send>,
    ) -> BoxFuture<'static, std::result::Result<(), ClientError>>;
}

impl Messenger for Client {
    fn send<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>> {
        Box::pin(Client::send(self, conversation, text))
    }

    fn send_file(
        &self,
        conversation: Conversation,
        file: OutgoingFile,
        progress: Box<dyn FnMut(&FilePart) + Send>,
    ) -> BoxFuture<'static, std::result::Result<(), ClientError>> {
        let client = self.clone();
        Box::pin(async move {
            let parts = file.parts().map_err(|e| ClientError(e.0))?;
            client.send_file(&conversation, parts, progress).await
        })
    }
}

impl Messenger for Mesh {
    fn send<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>> {
        Box::pin(Mesh::send(self, conversation, text))
    }

    fn send_file(
        &self,
        conversation: Conversation,
        file: OutgoingFile,
        progress: Box<dyn FnMut(&FilePart) + Send>,
    ) -> BoxFuture<'static, std::result::Result<(), ClientError>> {
        let mesh = self.clone();
        Box::pin(async move { Mesh::send_file(&mesh, &conversation, &file, progress).await })
    }
}

/// How this chat reaches your friends: through a relay, or straight to each one.
#[derive(Clone)]
enum Connection {
    Relay(Client),
    Direct(Mesh),
}

impl Connection {
    fn messenger(&self) -> Arc<dyn Messenger> {
        match self {
            Connection::Relay(client) => Arc::new(client.clone()),
            Connection::Direct(mesh) => Arc::new(mesh.clone()),
        }
    }

    async fn closed(&self) {
        match self {
            Connection::Relay(client) => client.closed().await,
            Connection::Direct(mesh) => mesh.closed().await,
        }
    }

    async fn close(&self) {
        match self {
            Connection::Relay(client) => client.close().await,
            Connection::Direct(mesh) => mesh.close().await,
        }
    }
}

/// What the chat shell shares with the app: who you talk to, and who knocks.
pub struct ChatState {
    pub store: Arc<KeyStore>,
    pub current: Mutex<Option<Conversation>>,
    /// The friends your relay turned away (when it runs in this chat), for /accept.
    pub requests: Option<Arc<Mutex<Vec<(String, PublicIdentity)>>>>,
    /// The friends you are linked with now, in relay-free mode (a relay does not say who is online).
    pub linked: Option<watch::Receiver<BTreeSet<String>>>,
}

/// Who a typed name means.
enum Named {
    Chat(Conversation),
    Nobody,
    /// A contact and a group: a message for one must not go to the other.
    Both,
}

/// How to say which of the two you mean.
fn which(name: &str) -> String {
    format!("you have a contact and a group called {name}: write @{name} for the contact, or [{name}] for the group")
}

impl ChatState {
    /// The group, or the contact, called `name`.
    fn find(&self, name: &str, group: bool) -> std::result::Result<Option<Conversation>, KeyStoreError> {
        if group {
            let members = self.store.group(name)?.filter(|members| !members.is_empty());
            return Ok(members.and_then(|members| Conversation::group_chat(name, members).ok()));
        }
        Ok(self.store.contact(name)?.map(|_| Conversation::Direct(name.to_owned())))
    }

    /// Who `typed` means: a name, or @name for only a contact and [name] for only a group.
    fn named(&self, typed: &str) -> std::result::Result<Named, KeyStoreError> {
        let group = typed.strip_prefix('[').and_then(|name| name.strip_suffix(']'));
        let (contact, group) = match (typed.strip_prefix('@'), group) {
            (Some(name), _) => (self.find(name, false)?, None),
            (_, Some(name)) => (None, self.find(name, true)?),
            _ => (self.find(typed, false)?, self.find(typed, true)?),
        };
        Ok(match (contact, group) {
            (Some(_), Some(_)) => Named::Both,
            (Some(chat), None) | (None, Some(chat)) => Named::Chat(chat),
            (None, None) => Named::Nobody,
        })
    }

    fn set_current(&self, conversation: Option<Conversation>) {
        *self.current.lock().unwrap() = conversation;
    }
}

/// What Tab completes. Not /send!, which is only for those who mean it.
const COMMANDS: [&str; 13] =
    ["/to", "/msg", "/send", "/invite", "/add", "/accept", "/verify", "/remove", "/newgroup", "/groupadd", "/contacts", "/help", "/quit"];

impl ChatList for ChatState {
    fn prompt(&self) -> String {
        match &*self.current.lock().unwrap() {
            None => "> ".into(),
            Some(c) if c.group().is_some() => format!("to [{c}]> "),
            Some(c) => format!("to {c}> "),
        }
    }

    fn current(&self) -> Option<Conversation> {
        self.current.lock().unwrap().clone()
    }

    /// Every chat there is: each contact, then each group. Empty if the store cannot be trusted.
    fn conversations(&self) -> Vec<Conversation> {
        let (Ok(contacts), Ok(groups)) = (self.store.contacts(), self.store.groups()) else { return vec![] };
        contacts
            .into_keys()
            .map(Conversation::Direct)
            .chain(groups.into_iter().filter_map(|(name, members)| Conversation::group_chat(&name, members).ok()))
            .collect()
    }

    /// Talk to `conversation` from now on (None: nobody), as it is now in your store.
    fn open(&self, conversation: Option<Conversation>) {
        let conversation = conversation.and_then(|c| self.find(c.name(), c.group().is_some()).ok().flatten());
        self.set_current(conversation);
    }

    fn completions(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let contacts = self.store.contacts().map(|c| c.into_keys().collect()).unwrap_or_default();
        let groups = self.store.groups().map(|g| g.into_keys().collect()).unwrap_or_default();
        (COMMANDS.iter().map(|c| c.to_string()).collect(), contacts, groups)
    }

    fn requests(&self) -> Vec<String> {
        self.requests.as_ref().map(|r| r.lock().unwrap().iter().map(|(name, _)| name.clone()).collect()).unwrap_or_default()
    }

    fn online(&self, name: &str) -> Option<bool> {
        self.linked.as_ref().map(|linked| linked.borrow().contains(name))
    }

    fn key(&self, name: Option<&str>) -> Option<PublicIdentity> {
        let snapshot = self.store.snapshot().ok()?;
        name.map_or(Some(snapshot.public_key), |name| snapshot.member(name))
    }

    fn invite(&self) -> Option<String> {
        Some(own_invite(&self.store, self.store.public_key().ok()?).ok()?.encode())
    }
}

pub const HELP: &str = "  Talking
  /to <contact|group>          talk to someone; then just type your messages
  /msg <contact|group> <text>  send one message elsewhere, staying where you are
  /send [<name>] <file>        send a JPEG, PNG or WebP photo, to the current chat
                               or to <name>, without its place, camera and name
  /send! [<name>] <file>       send any file; what can't be cleaned goes as it is,
                               with all it says about you
  Friends
  /invite                      show your invite code, to send to friends
  /add <invite code>           add a friend from their invite code
  /accept [<name>]             let in a friend who asks to join your relay
  /verify <contact>            show safety numbers to compare in person
  /remove <contact>            forget a contact
  /newgroup <name> <contacts>  make a group of contacts
  /groupadd <group> <contact>  add a contact to a group
  /contacts                    list contacts and groups
  /help                        show this help
  /quit                        leave";

/// A path as typed, or as a terminal pastes a file dropped into it: maybe
/// quoted, or with its spaces escaped, maybe starting with ~.
pub fn typed_path(text: &str) -> PathBuf {
    let text = text.trim();
    let bytes = text.as_bytes();
    let text = if text.len() > 1 && bytes[0] == bytes[text.len() - 1] && (bytes[0] == b'\'' || bytes[0] == b'"') {
        text[1..text.len() - 1].to_owned()
    } else {
        text.replace("\\ ", " ")
    };
    match text.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') => {
            PathBuf::from(format!("{}{rest}", user_home().display()))
        }
        _ => PathBuf::from(text),
    }
}

/// Turns typed lines into actions. Kept apart from networking so it is testable.
///
/// `ask` says whether the screen can ask questions (yes or no) for the
/// commands that need one, such as /add; without it they say how to do it in a
/// terminal instead. `echo` shows what you send as a line of its own, for the
/// app, where what you typed is not left on the screen.
pub struct ChatShell {
    client: Arc<dyn Messenger>,
    pub state: Arc<ChatState>,
    screen: Arc<dyn Screen>,
    pub max_file_size: u64,
    ask: bool,
    echo: bool,
    /// The app: Enter on an empty line opens a menu of all you can do.
    menu: bool,
    clock: fn() -> String,
    /// Files being sent, in the background.
    transfers: Vec<tokio::task::JoinHandle<()>>,
    closing: watch::Sender<bool>,
}

impl ChatShell {
    pub fn new(client: Arc<dyn Messenger>, state: Arc<ChatState>, screen: Arc<dyn Screen>, max_file_size: u64) -> ChatShell {
        ChatShell {
            client,
            state,
            screen,
            max_file_size,
            ask: true,
            echo: false,
            menu: false,
            clock,
            transfers: Vec::new(),
            closing: watch::channel(false).0,
        }
    }

    pub fn for_app(mut self, app: bool) -> ChatShell {
        self.echo = app;
        self.menu = app;
        self
    }

    pub fn without_questions(mut self) -> ChatShell {
        self.ask = false;
        self
    }

    pub fn with_clock(mut self, clock: fn() -> String) -> ChatShell {
        self.clock = clock;
        self
    }

    fn out(&self, line: impl Into<Line>) {
        self.screen.show(line.into());
    }

    fn say(&self, text: &str) {
        self.screen.show(notice(text));
    }

    fn store(&self) -> &KeyStore {
        &self.state.store
    }

    pub fn current(&self) -> Option<Conversation> {
        self.state.current()
    }

    /// Who what you type goes to.
    pub fn prompt(&self) -> String {
        self.state.prompt()
    }

    /// Say who you can talk to; with a single contact, talk to them right away.
    pub fn greet(&self) {
        let (contacts, groups) = match (self.store().contacts(), self.store().groups()) {
            (Ok(c), Ok(g)) => (c.into_keys().collect::<Vec<_>>(), g.into_keys().collect::<Vec<_>>()),
            (Err(e), _) | (_, Err(e)) => return self.say(&format!("cannot use your contact list: {e}")),
        };
        if contacts.is_empty() && self.state.requests.is_some() {
            self.say(&format!(
                "no contacts yet. Send your invite code to friends: when they connect, you are asked here to let them in. {}",
                self.more()
            ));
            return self.show_invite();
        }
        if contacts.is_empty() {
            let how = if self.menu { "from the menu" } else { "with /add <code>" };
            self.say(&format!("no contacts yet. Send your invite code to a friend, and add theirs here {how}. {}", self.more()));
            return self.show_invite();
        }
        let listed: String = groups.iter().map(|g| format!(", [{g}]")).collect();
        self.say(&format!("contacts: {}{listed}", contacts.join(", ")));
        if contacts.len() == 1 {
            self.state.set_current(Some(Conversation::Direct(contacts[0].clone())));
            self.say(&format!("talking to {}: just type. {}", contacts[0], self.more()));
        } else if self.menu {
            self.say(&format!("pick who to talk to on the left (Ctrl-N/Ctrl-P), then just type. {}", self.more()));
        } else {
            self.say(&format!("pick who to talk to with /to <name>, then just type. {}", self.more()));
        }
    }

    /// Where to find everything else.
    fn more(&self) -> &'static str {
        if self.menu {
            "Press Enter on an empty line for the menu: everything else is there"
        } else {
            "/help for commands"
        }
    }

    // --- talking -----------------------------------------------------------------

    /// Process one line. Returns false when the user wants to quit.
    pub async fn handle_line(&mut self, line: &str) -> bool {
        let line = line.trim();
        if line.is_empty() {
            return true;
        }
        if line.starts_with('/') {
            let (name, rest) = line.split_once(' ').unwrap_or((line, ""));
            let rest = rest.trim();
            let result = match name.to_lowercase().as_str() {
                "/to" => self.to(rest).map(|()| true),
                "/msg" => self.msg(rest).await.map(|()| true),
                "/send" => self.send_file(rest, false).map(|()| true),
                "/send!" => self.send_file(rest, true).map(|()| true),
                "/invite" => {
                    self.show_invite();
                    Ok(true)
                }
                "/add" => self.add(rest).await,
                "/accept" => self.accept(rest).await,
                "/verify" => self.verify(rest).map(|()| true),
                "/remove" => self.remove(rest).await,
                "/newgroup" => self.new_group(rest).map(|()| true),
                "/groupadd" => self.group_add(rest).map(|()| true),
                "/contacts" => self.contacts().map(|()| true),
                "/help" => {
                    if self.menu {
                        self.out("  No need to remember these: press Enter on an empty line for the menu.");
                    }
                    self.out(HELP);
                    Ok(true)
                }
                "/quit" => Ok(false),
                _ => {
                    self.say("unknown command; type /help");
                    Ok(true)
                }
            };
            return result.unwrap_or_else(|e| {
                // Fail closed: commands read the store before acting, so
                // nothing was sent or changed. The chat itself goes on.
                self.say(&format!("cannot use your contact list: {e}"));
                true
            });
        }
        match self.current() {
            None => self.say("choose who to talk to first: /to <contact|group>  (or use /msg)"),
            Some(conversation) => self.send(&conversation, line).await,
        }
        true
    }

    async fn send(&self, conversation: &Conversation, text: &str) {
        if let Err(e) = self.client.send(conversation, text).await {
            return self.say(&format!("not sent: {e}"));
        }
        if self.echo {
            let mut parts = vec![(Style::Time, format!("[{}] ", (self.clock)()))];
            if conversation.group().is_some() {
                parts.push((Style::Group, format!("[{conversation}] ")));
            }
            parts.push((Style::Own, "you".into()));
            parts.push((Style::Plain, format!(": {text}")));
            self.out(Line::new(parts).in_chat(chat_key(conversation.name(), conversation.group().is_some()), false));
        }
    }

    fn to(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        if rest.is_empty() {
            self.say("usage: /to <contact|group>");
            return Ok(());
        }
        match self.state.named(rest)? {
            Named::Nobody => self.say(&format!("unknown contact or group '{rest}'")),
            Named::Both => self.say(&which(rest)),
            Named::Chat(conversation) => {
                self.say(&format!("now talking to {conversation}"));
                self.state.set_current(Some(conversation));
            }
        }
        Ok(())
    }

    async fn msg(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        let (name, text) = rest.split_once(' ').unwrap_or((rest, ""));
        if name.is_empty() || text.trim().is_empty() {
            self.say("usage: /msg <contact|group> <text>");
            return Ok(());
        }
        match self.state.named(name)? {
            Named::Nobody => self.say(&format!("unknown contact or group '{name}'")),
            Named::Both => self.say(&format!("not sent: {}", which(name))),
            Named::Chat(conversation) => self.send(&conversation, text.trim()).await,
        }
        Ok(())
    }

    /// A photo is cleaned first; any other file is sent only if you `insist`.
    fn send_file(&mut self, rest: &str, insist: bool) -> std::result::Result<(), KeyStoreError> {
        if rest.is_empty() {
            let send = if insist { "/send!" } else { "/send" };
            self.say(&format!("usage: {send} <file>, or {send} <contact|group> <file>"));
            return Ok(());
        }
        let (name, path) = rest.split_once(' ').unwrap_or((rest, ""));
        let named = if path.trim().is_empty() { Named::Nobody } else { self.state.named(name)? };
        let (conversation, path) = match named {
            Named::Chat(conversation) => (Some(conversation), path),
            Named::Nobody => (self.current(), rest), // the whole line is the file
            Named::Both => {
                self.say(&format!("not sent: {}", which(name)));
                return Ok(());
            }
        };
        let Some(conversation) = conversation else {
            self.say("choose who to send it to first: /to <contact|group>, or /send <contact|group> <file>");
            return Ok(());
        };
        let outgoing = match OutgoingFile::for_sending(&typed_path(path), self.max_file_size, insist) {
            Ok(outgoing) => outgoing,
            Err(e) => {
                self.say(&format!("not sent: {e}"));
                return Ok(());
            }
        };
        // You see your own name for it, your friend the one that says nothing.
        let own_name = clean_name(&outgoing.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        let how = if outgoing.cleaned { "cleaned" } else { "NOT cleaned" };
        self.say(&format!(
            "sending {own_name} ({}) to {conversation}, {how}, as {}; you can go on chatting",
            human_size(outgoing.size),
            outgoing.name
        ));
        let (client, screen, mut closing) = (self.client.clone(), self.screen.clone(), self.closing.subscribe());
        self.transfers.retain(|t| !t.is_finished());
        self.transfers.push(tokio::spawn(async move {
            let (name, to) = (own_name, conversation.to_string());
            let mut shown = 0; // percent
            let (progress_screen, progress_name, progress_to) = (screen.clone(), name.clone(), to.clone());
            let progress = Box::new(move |part: &FilePart| {
                let percent = 100 * (part.index + 1) / part.count / 25 * 25;
                if shown < percent && percent < 100 {
                    shown = percent;
                    progress_screen.show(notice(&format!("sending {progress_name} to {progress_to}: {percent}%")));
                }
            });
            let sending = client.send_file(conversation, outgoing, progress);
            let said = tokio::select! {
                biased; // a transfer that is done was sent, even as the chat ends
                result = sending => match result {
                    Ok(()) => format!("sent {name} to {to}"),
                    Err(e) => format!("stopped sending {name}: {e}"),
                },
                _ = closing.wait_for(|c| *c) => format!("stopped sending {name}: the chat ended"),
            };
            screen.show(notice(&said));
        }));
        Ok(())
    }

    /// Stop sending files.
    pub async fn close(&mut self) {
        let _ = self.closing.send(true);
        for transfer in self.transfers.drain(..) {
            let _ = transfer.await;
        }
    }

    fn verify(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        if rest.is_empty() {
            self.say("usage: /verify <contact>");
            return Ok(());
        }
        let (key, own) = (self.store().contact(rest)?, self.store().public_key()?);
        let Some(key) = key else {
            self.say(&format!("unknown contact '{rest}'"));
            return Ok(());
        };
        self.out(format!("  {rest}'s safety number:  {}", key.fingerprint()));
        self.out(format!("  your safety number:     {}", own.fingerprint()));
        self.out("  Compare both with them in person or on a call. If they differ, stop using this contact.");
        Ok(())
    }

    fn contacts(&self) -> std::result::Result<(), KeyStoreError> {
        let (contacts, groups) = (self.store().contacts()?, self.store().groups()?);
        if contacts.is_empty() {
            self.say("no contacts yet: add a friend with /add <their invite code>");
        }
        for (name, key) in contacts {
            let online = match self.state.online(&name) {
                Some(true) => "  online",
                Some(false) => "  offline",
                None => "",
            };
            self.out(format!("  {name:<16} {}{online}", key.fingerprint()));
        }
        for (name, members) in groups {
            self.out(format!("  [{name}] {}", members.join(", ")));
        }
        Ok(())
    }

    // --- friends -------------------------------------------------------------------

    fn show_invite(&self) {
        let shown = (|| -> std::result::Result<_, KeyStoreError> {
            let key = self.store().public_key()?;
            Ok((own_invite(self.store(), key)?.encode(), key.fingerprint()))
        })();
        match shown {
            Err(e) => self.say(&format!("cannot use your contact list: {e}")),
            Ok((code, fingerprint)) => {
                self.say("your invite code (not secret; send it to friends, they add it with /add):");
                self.out(code);
                self.say(&format!("your safety number, to compare with theirs on a call or in person: {fingerprint}"));
            }
        }
    }

    /// Ask a yes/no question; None when you left the chat instead of answering.
    async fn yes(&self, question: &str) -> Option<bool> {
        self.screen.asking(question);
        self.say(question);
        let answer = self.screen.read_line(YES_OR_NO.into()).await?;
        Some(["y", "yes"].contains(&answer.trim().to_lowercase().as_str()))
    }

    fn needs_terminal(&self, command: &str) -> bool {
        if !self.ask {
            self.say(&format!("this chat cannot ask you questions: use '{command}' in a terminal"));
        }
        !self.ask
    }

    /// Returns Ok(false) when you left the chat instead of answering.
    async fn add(&mut self, rest: &str) -> std::result::Result<bool, KeyStoreError> {
        if rest.is_empty() {
            self.say("usage: /add <invite code>   (the chatty1.... or chatty2.... line a friend sent you)");
            return Ok(true);
        }
        let invite = match Invite::decode(rest) {
            Ok(invite) => invite,
            Err(e) => {
                self.say(&format!("not added: {e}"));
                return Ok(true);
            }
        };
        if invite.username == self.store().username()? || invite.key == self.store().public_key()? {
            self.say("not added: that is your own invite code. Send it to friends, and add theirs");
            return Ok(true);
        }
        let known = self.store().contact(&invite.username)? == Some(invite.key);
        match self.verify_and_add(&invite.username, invite.key, "chatty add <code>").await? {
            Some(true) => {}
            Some(false) => {
                if known {
                    self.note_inbox(&invite)?;
                }
                return Ok(true);
            }
            None => return Ok(false),
        }
        self.say("they need your invite code too, if they do not have it yet (/invite)");
        if invite.inbox().is_some() {
            self.note_inbox(&invite)?;
            return Ok(true);
        }
        let current = self.store().relay()?;
        match (invite.relay(), &current) {
            (Some(relay), None) => {
                self.store().set_relay(Some(relay.clone()))?;
                self.say(&format!("your relay is now {}", describe_relay(relay)));
            }
            (Some(relay), Some(current)) if relay != current => self.say(&format!(
                "{} uses another relay, {}; you stay on yours. To switch: {}",
                invite.username,
                describe_relay(relay),
                relay_command(relay)
            )),
            _ => {}
        }
        Ok(true)
    }

    /// Save the inbox in a contact's invite if they have none, else say it is
    /// new (replacing one asks, which `chatty add` in a terminal does).
    fn note_inbox(&self, invite: &Invite) -> std::result::Result<(), KeyStoreError> {
        let (Some(inbox), name) = (invite.inbox(), &invite.username) else { return Ok(()) };
        match self.store().inbox(name)? {
            None => {
                self.store().set_inbox(name, Some(inbox.clone()))?;
                self.say(&format!("{name} chats without a relay, over Tor: saved their inbox, {}", describe_relay(inbox)));
            }
            Some(current) if current != *inbox => self.say(&format!(
                "{name} has a new inbox, {}; you keep the one you had. To take the new one, add their code again in a \
                 terminal: chatty add <code>",
                describe_relay(inbox)
            )),
            Some(_) => {}
        }
        Ok(())
    }

    async fn accept(&mut self, rest: &str) -> std::result::Result<bool, KeyStoreError> {
        let waiting: Vec<(String, PublicIdentity)> = self.state.requests.as_ref().map(|r| r.lock().unwrap().clone()).unwrap_or_default();
        let mut rest = rest.to_owned();
        if rest.is_empty() && waiting.len() == 1 {
            rest = waiting[0].0.clone(); // the one friend waiting: no need to name them
        }
        if rest.is_empty() {
            if self.state.requests.is_none() {
                self.say("your relay does not run in this chat: add friends with /add <their invite code>");
            } else if waiting.is_empty() {
                self.say("nobody is asking to join your relay right now");
            } else {
                // strangers can knock too: only the latest are worth a look
                let names: Vec<&str> = waiting.iter().rev().take(20).rev().map(|(n, _)| n.as_str()).collect();
                let more = match waiting.len() - names.len() {
                    0 => String::new(),
                    n => format!(" (and {n} before them)"),
                };
                self.say(&format!("asking to join: {}{more}. Let one in with /accept <name>", names.join(", ")));
            }
            return Ok(true);
        }
        let Some((_, key)) = waiting.iter().find(|(name, _)| *name == rest) else {
            self.say(&format!("'{rest}' is not asking to join your relay. They connect with your invite code, then you are asked here"));
            return Ok(true);
        };
        let added = self.verify_and_add(&rest, *key, "chatty add <code>").await?;
        if added == Some(true) {
            if let Some(requests) = &self.state.requests {
                requests.lock().unwrap().retain(|(name, _)| *name != rest);
            }
            if self.store().direct()?.is_some() && self.store().inbox(&rest)?.is_none() {
                self.say(&format!(
                    "{rest} gets in at their next try, in a few minutes at most. Ask for their invite code too, and add it with /add: \
                     without it, only {rest} can start the connection"
                ));
            } else {
                self.say(&format!("{rest} gets in at their next try, in a few seconds"));
            }
        }
        Ok(added.is_some())
    }

    /// Compare safety numbers with `name`, then add them with `key`. Some(true)
    /// if added, None if you left the chat instead of answering, else Some(false)
    /// (and you are told why).
    async fn verify_and_add(
        &mut self,
        name: &str,
        key: PublicIdentity,
        terminal_command: &str,
    ) -> std::result::Result<Option<bool>, KeyStoreError> {
        match self.store().contact(name)? {
            Some(known) if known == key => {
                self.say(&format!("{name} is a contact already. /to {name} to talk"));
                return Ok(Some(false));
            }
            Some(_) => {
                self.say(&format!(
                    "not added: {name} is already stored with a DIFFERENT key. If you have verified the new one with them, \
                     /remove {name} first, then add it"
                ));
                return Ok(Some(false));
            }
            None => {}
        }
        if self.needs_terminal(terminal_command) {
            return Ok(Some(false));
        }
        let theirs = format!("{name}'s safety number:");
        self.say(&format!("{theirs} {}", key.fingerprint()));
        self.say(&format!(
            "{:<width$} {}",
            "your safety number:",
            self.store().public_key()?.fingerprint(),
            width = theirs.chars().count()
        ));
        self.say(&format!("Call {name} (or meet) and read both numbers aloud. If someone is posing as {name}, they will not match."));
        match self.yes(&format!("Do they match what {name} reads to you? (yes/no)")).await {
            None => return Ok(None),
            Some(false) => {
                self.say(&format!("{name} not added"));
                return Ok(Some(false));
            }
            Some(true) => {}
        }
        if let Err(e) = self.store().add_contact(name, key) {
            self.say(&format!("not added: {e}"));
            return Ok(Some(false));
        }
        if self.current().is_none() {
            // talking to nobody yet: talk to them (and say so there)
            self.state.open(Some(Conversation::Direct(name.to_owned())));
            self.say(&format!("added {name}"));
            self.say(&format!("talking to {name}: just type"));
        } else {
            self.say(&format!("added {name}; talk to them with /to {name}"));
        }
        Ok(Some(true))
    }

    async fn remove(&mut self, rest: &str) -> std::result::Result<bool, KeyStoreError> {
        if rest.is_empty() {
            self.say("usage: /remove <contact>");
            return Ok(true);
        }
        if self.store().contact(rest)?.is_none() {
            self.say(&format!("unknown contact '{rest}'"));
            return Ok(true);
        }
        if self.needs_terminal(&format!("chatty remove-contact {rest}")) {
            return Ok(true);
        }
        let question = format!(
            "Remove {rest}? Nothing more is sent to or accepted from them, and they can no longer log in to a relay you run. (yes/no)"
        );
        match self.yes(&question).await {
            None => return Ok(false),
            Some(false) => {
                self.say(&format!("kept {rest}"));
                return Ok(true);
            }
            Some(true) => {}
        }
        self.store().remove_contact(rest)?;
        if let Some(current) = self.current().filter(|c| c.recipients().iter().any(|r| r == rest)) {
            self.state.open(current.group().is_some().then_some(current));
        }
        self.say(&format!("removed {rest}"));
        Ok(true)
    }

    fn new_group(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        let mut words = rest.split_whitespace();
        let name = words.next().unwrap_or("");
        let members: Vec<String> = words.map(str::to_owned).collect();
        if members.is_empty() {
            self.say("usage: /newgroup <name> <contact> [<contact>...]");
            return Ok(());
        }
        if let Err(e) = self.store().create_group(name, &members) {
            self.say(&format!("no group made: {e}"));
            return Ok(());
        }
        self.say(&format!(
            "made group {name}: {}. Each of them should make the same group, or your messages show as (unconfirmed) to them. /to {name} to talk",
            members.join(", ")
        ));
        Ok(())
    }

    fn group_add(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        let (name, member) = rest.split_once(' ').unwrap_or((rest, ""));
        let member = member.trim();
        if name.is_empty() || member.is_empty() {
            self.say("usage: /groupadd <group> <contact>");
            return Ok(());
        }
        if let Err(e) = self.store().add_group_member(name, member) {
            self.say(&format!("not added: {e}"));
            return Ok(());
        }
        if let Some(current) = self.current().filter(|c| c.group() == Some(name)) {
            self.state.open(Some(current)); // send to the new member too
        }
        self.say(&format!("added {member} to {name}"));
        Ok(())
    }
}

// --- the chat command ---------------------------------------------------------------

/// Where received files are saved: a folder of Chatty's own in your Downloads, if you have one.
fn downloads_folder(home: &Path) -> PathBuf {
    let downloads = user_home().join("Downloads");
    if downloads.is_dir() {
        downloads.join("chatty")
    } else {
        home.join("received")
    }
}

fn cmd_chat(args: &ChatArgs, store: &Arc<KeyStore>, identity: Option<Arc<Identity>>) -> Result<()> {
    let set_up_now = identity.is_some();
    let full_screen = !args.simple && pages_fit();
    let identity = match identity {
        Some(identity) => identity,
        None if full_screen && store.exists() => match unlock_page(store)? {
            Some(identity) => identity,
            None => return Ok(()),
        },
        None => unlock(store, false)?,
    };
    if args.host.is_none() && !set_up_now && full_screen && store.direct()?.is_none() && store.relay()?.is_none() {
        // the first run was left before its end: go on from there
        match first_run(store, Some(identity))? {
            Some(identity) => return cmd_chat(args, store, Some(identity)),
            None => return Ok(()),
        }
    }
    if let (None, Some(own)) = (&args.host, store.direct()?) {
        if args.port.is_some() || args.fingerprint.is_some() {
            return fail("--port and --fingerprint need a HOST; without one, you chat without a relay ('chatty direct')");
        }
        return runtime()?.block_on(chat_direct(own, store.clone(), identity, args.max_file_size * (1 << 20), args.simple));
    }
    window::release(); // from here on, there may be something to say or ask first
    if full_screen && !set_up_now {
        warn_if_unanchored(store);
    }
    if args.host.is_none() && store.relay()?.is_none() && interactive() {
        println!("You have no relay yet: the server you and your friends chat through.");
        choose_relay(store)?;
    }
    let mut target = chat_destination(args, store)?;
    let mut here = if args.host.is_none() { own_relay(store, &store.home.join("relay"))? } else { None };
    let mut address = None;
    if let Some(own) = here.clone().filter(found_by_itself) {
        // set up by 'chatty host': its address may have changed
        let (name, found) = recheck_address(store, &own, own.port)?;
        target.host = name.clone();
        here = Some(Relay::new(&name, own.port, own.fingerprint).map_err(CliError::Message)?);
        address = Some(found);
    }
    let max_file_size = args.max_file_size * (1 << 20);
    runtime()?.block_on(chat(target, store.clone(), identity, max_file_size, here, address, args.simple))
}

/// Where to chat: as given, else your saved relay. Always TLS: pinned to a
/// fingerprint if there is one, else checked by the system's certificate authorities.
fn chat_destination(args: &ChatArgs, store: &KeyStore) -> Result<Target> {
    let relay = match &args.host {
        None => {
            if args.port.is_some() || args.fingerprint.is_some() {
                return fail("--port and --fingerprint need a HOST; without one, your saved relay is used");
            }
            match store.relay()? {
                // trusted: from your signed store
                Some(relay) => relay,
                None => {
                    return fail(
                        "no relay saved yet. Add a friend's invite with 'chatty add <code>', or give one: 'chatty relay HOST' or 'chatty chat HOST'",
                    )
                }
            }
        }
        Some(host) => Relay::new(host, args.port.unwrap_or(DEFAULT_PORT), args.fingerprint).map_err(CliError::Message)?,
    };
    let security = match relay.fingerprint {
        Some(pin) => Security::Pinned(pin),
        None => Security::System,
    };
    let mut target = Target::new(&relay.host, relay.port, security);
    // trusted: from your signed store, so nobody can quietly turn it off
    if let Some(setting) = store.tor()? {
        target.proxy = Some(setting.socks);
        target.timeout = tor::CONNECT_TIMEOUT;
    }
    Ok(target)
}

/// What to do about a failed login, when there is something to do.
pub fn login_advice(error: &LoginError) -> &'static str {
    match error.kind {
        LoginFailure::ConnectionRefused => "Is the relay running? Nothing answers on that port; ask the relay's host.",
        LoginFailure::PinMismatch => {
            "If the relay's host tells you they replaced its certificate, ask them for their new invite code and add it \
             with 'chatty add <code>'. Otherwise do not connect: someone may be posing as the relay."
        }
        LoginFailure::UnknownCertificate => {
            "No certificate authority vouches for this relay's certificate. A Chatty relay makes its own: add the host's \
             invite code with 'chatty add <code>', or pass the fingerprint 'chatty serve' printed: chatty chat HOST --fingerprint F"
        }
        LoginFailure::NotMember => {
            "The relay lets in only the contacts of the friend who runs it. Send them your invite code (below); once they \
             have added it, try again."
        }
        LoginFailure::Other => "",
    }
}

/// The app for a person at a terminal (or the simple screen, if asked for);
/// plain lines for pipes and scripts.
fn open_screen(simple: bool, title: &str) -> (Arc<dyn Screen>, Option<Arc<ChatApp>>) {
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && std::env::var("TERM").as_deref() != Ok("dumb");
    if terminal && !simple {
        let app = Arc::new(ChatApp::new(title));
        return (app.clone(), Some(app));
    }
    if terminal {
        if let Ok(screen) = SimpleScreen::new() {
            return (Arc::new(screen), None);
        }
    }
    (Arc::new(PlainScreen::default()), None)
}

/// What your relay (or inbox), running in this chat, tells `told`: who it turned away, and its log.
fn watch_relay(told: &Arc<RelayNotices>, me: &str, own_key: PublicIdentity) -> (OnRefused, Log) {
    let (knocks, logged, own_name) = (told.clone(), told.clone(), me.to_owned());
    let knocked: OnRefused = Arc::new(move |username: &str, key: PublicIdentity| {
        if username != own_name && key != own_key {
            // not you, turned away while your list is untrusted
            knocks.knock(username, key);
        }
    });
    (knocked, Arc::new(move |level, text: &str| logged.log(level, text)))
}

/// Your contacts' inboxes, re-read on every access. Fails closed, as [`LiveContacts`] does.
struct LiveInboxes(Arc<KeyStore>);

impl mesh::Inboxes for LiveInboxes {
    fn all(&self) -> std::collections::BTreeMap<String, Relay> {
        self.0.inboxes().unwrap_or_default()
    }
}

/// Chat without a relay: run your inbox behind Tor, and link up with each friend online.
async fn chat_direct(own: Relay, store: Arc<KeyStore>, identity: Arc<Identity>, max_file_size: u64, simple: bool) -> Result<()> {
    let (screen, app) = open_screen(simple, &format!("Chatty · {} · direct, over Tor", store.username()?));
    // The window is there at once, and says what it waits for; the other screens say it in words.
    let doing: Box<dyn Fn(&str) + Send + Sync> = match app.clone() {
        Some(app) => {
            app.start();
            Box::new(move |what| app.set_connection(what))
        }
        None => Box::new(|what| println!("{what}...")),
    };
    let result = chat_direct_on(&screen, app, own, store, identity, max_file_size, &*doing).await;
    if result.is_err() {
        screen.close().await; // before saying why
    }
    result
}

async fn chat_direct_on(
    screen: &Arc<dyn Screen>,
    app: Option<Arc<ChatApp>>,
    own: Relay,
    store: Arc<KeyStore>,
    identity: Arc<Identity>,
    max_file_size: u64,
    doing: &(dyn Fn(&str) + Send + Sync),
) -> Result<()> {
    let me = store.username()?;
    if tor_bundle::outdated() {
        doing("Getting the new Tor");
        let got = tokio::task::spawn_blocking(|| tor_bundle::get(&|_| {})).await;
        if let Ok(Err(e)) = got {
            screen.show(notice(&format!("{e}; going on with the Tor you have")));
        }
    }
    doing("Starting Tor");
    harden_process(); // before the inbox's private key is read
    let directory = store.home.join(INBOX_DIR);
    let (cert, key) = ensure_certificate(&directory, &own.host)?;
    if Some(certificate_fingerprint(&cert)?) != own.fingerprint {
        return fail(
            "your inbox's certificate is not the one in your invite code; make it again: chatty direct off, then chatty direct on",
        );
    }
    let notices = Arc::new(RelayNotices::new(screen.clone()));
    let (knocked, log) = watch_relay(&notices, &me, *identity.public());
    let mut config = RelayConfig::new(&own.host, Some(server_config(&cert, &key)?), log.clone());
    config.members = Some(Arc::new(LiveMembers { store: store.clone(), log: log.clone() }));
    config.on_refused = Some(knocked);
    let mut inbox = mesh::Inbox::start(config, &me, 0).await.map_err(|e| CliError::Message(e.to_string()))?;
    let service = match run_onion_service(&directory, &own.host, own.port, inbox.tor_port(), true, log).await {
        Ok(service) => service,
        Err(e) => {
            inbox.stop().await;
            return Err(e);
        }
    };
    let listener = Arc::new(TerminalListener::new(screen.clone(), store.clone()));
    let (folder, saves) = (downloads_folder(&store.home), listener.clone());
    let history = SentLately::default(); // one for every link, so that a new one starts no new hour
    let config = MeshConfig {
        username: me.clone(),
        identity,
        contacts: Arc::new(LiveContacts(store.clone())),
        inboxes: Arc::new(LiveInboxes(store.clone())),
        listener,
        files: Arc::new(move || {
            let limits = InboxLimits { max_size: max_file_size, ..InboxLimits::default() };
            Some(FileInbox::new(folder.clone(), saves.clone(), limits).counting_in(history.clone()))
        }),
        options: Options::default(),
        timing: mesh::Timing::default(),
        own,
        proxy: service.socks.expect("asked for"),
    };
    let mesh = Mesh::start(config, inbox).await.map_err(|e| CliError::Message(e.message))?;
    let watching = tokio::spawn(tell_who_is_online(mesh.watch_linked(), screen.clone(), app.clone()));
    let mut hello = vec![
        format!("chatting without a relay, over Tor, as {me}. Tor can take a few minutes to connect you with friends who are online"),
        "friends can reach you while this chat is open. When someone with your invite code connects, you are asked here to let them in"
            .into(),
    ];
    if app.is_some() {
        hello.extend(unanchored(&store)); // the command line said it before, but not the pages
    }
    chat_until_done(screen.clone(), app, Connection::Direct(mesh), &store, max_file_size, hello, Some(notices)).await;
    watching.abort();
    drop(service); // and its Tor
    Ok(())
}

/// Follow who is online: the app marks them in its list; the other screens get a line.
async fn tell_who_is_online(mut linked: watch::Receiver<BTreeSet<String>>, screen: Arc<dyn Screen>, app: Option<Arc<ChatApp>>) {
    let mut before = BTreeSet::new();
    loop {
        let now = linked.borrow_and_update().clone();
        match &app {
            Some(app) => app.redraw(),
            None => {
                now.difference(&before).for_each(|name| screen.show(notice(&format!("{name} is online"))));
                before.difference(&now).for_each(|name| screen.show(notice(&format!("{name} went offline"))));
            }
        }
        before = now;
        if linked.changed().await.is_err() {
            return;
        }
    }
}

async fn chat(
    target: Target,
    store: Arc<KeyStore>,
    identity: Arc<Identity>,
    max_file_size: u64,
    here: Option<Relay>,
    address: Option<Address>,
    simple: bool,
) -> Result<()> {
    let me = store.username()?;
    let title = format!("Chatty · {me} · relay {}:{}{}", target.host, target.port, if here.is_some() { " (on this computer)" } else { "" });
    let (screen, app) = open_screen(simple, &title);
    let mut notices = None;
    let mut relay = None;
    let mut renewing = None;
    if let Some(own) = &here {
        let told = Arc::new(RelayNotices::new(screen.clone()));
        let (knocked, log) = watch_relay(&told, &me, *identity.public());
        relay = start_relay_here(&store, own, Some(knocked), log.clone()).await?;
        if relay.is_some() {
            notices = Some(told); // else another relay serves the port: nobody knocks here
        }
        if let Some(address) = address.clone().filter(|a| a.lease > 0) {
            renewing = Some(tokio::spawn(keep_forwarding(address, own.port, log)));
        }
    }
    let listener = Arc::new(TerminalListener::new(screen.clone(), store.clone()));
    let result = async {
        let client = connect(&target, &store, &identity, &listener, max_file_size, here.as_ref()).await?;
        let mut hello = vec![format!("connected to {}:{} as {me}", target.host, target.port)];
        if notices.is_some() {
            hello.push(
                "your relay runs in this chat: friends can chat while it is open. When a friend with your invite code connects, you are asked here to let them in"
                    .into(),
            );
        }
        chat_until_done(screen.clone(), app, Connection::Relay(client), &store, max_file_size, hello, notices).await;
        Ok(())
    }
    .await;
    if let Some(renewing) = renewing {
        renewing.abort();
    }
    if let Some((mut relay, service)) = relay {
        relay.stop().await;
        drop(service); // and its Tor
        if let (Some(address), Some(own)) = (address, here) {
            let _ = tokio::task::spawn_blocking(move || close_port(address, own.port)).await;
        }
    }
    result
}

/// Log in, explaining what went wrong. At a terminal, wait while the relay's
/// host has not let you in yet, and offer to try again after anything else
/// (say, once your friend has started the relay).
async fn connect(
    target: &Target,
    store: &Arc<KeyStore>,
    identity: &Arc<Identity>,
    listener: &Arc<TerminalListener>,
    max_file_size: u64,
    here: Option<&Relay>,
) -> Result<Client> {
    let mut waiting = false;
    loop {
        let dial = match here {
            // your own relay, on this computer: no trip through the router
            Some(own) => {
                let mut dial = Target::new("127.0.0.1", own.port, Security::Pinned(own.fingerprint.expect("own relays are pinned")));
                dial.name = Some(own.host.clone());
                dial
            }
            None => target.clone(),
        };
        let limits = InboxLimits { max_size: max_file_size, ..InboxLimits::default() };
        let inbox = FileInbox::new(downloads_folder(&store.home), listener.clone(), limits);
        let contacts = Arc::new(LiveContacts(store.clone()));
        let result =
            Client::connect(&store.username()?, identity.clone(), contacts, listener.clone(), Some(inbox), Options::default(), &dial).await;
        let error = match result {
            Ok(client) => {
                if waiting {
                    println!("You are in.");
                }
                return Ok(client);
            }
            Err(error) => error,
        };
        if error.kind == LoginFailure::NotMember && interactive() {
            if !waiting {
                println!("{}", waiting_to_be_let_in(store));
                waiting = true;
            }
            tokio::time::sleep(WAIT_TO_BE_LET_IN).await;
            continue;
        }
        let mut advice = login_advice(&error).to_owned();
        if error.kind == LoginFailure::NotMember {
            let code = store.public_key().and_then(|key| Ok(Invite::new(&store.username()?, key, store.relay()?).encode()));
            advice.push('\n');
            advice.push_str(&code.unwrap_or_else(|_| "None".into()));
        }
        let message = if advice.is_empty() { error.message.clone() } else { format!("{}\n{advice}", error.message) };
        if !interactive() {
            return fail(message);
        }
        eprintln!("{message}\n");
        if !tokio::task::spawn_blocking(|| confirm_default_yes("Try again?")).await.unwrap_or(false) {
            return fail("not connected");
        }
    }
}

fn waiting_to_be_let_in(store: &KeyStore) -> String {
    let fingerprint = store.public_key().map(|k| k.fingerprint()).unwrap_or_else(|_| "None".into());
    let code = store
        .public_key()
        .and_then(|key| Ok(Invite::new(&store.username()?, key, store.relay()?).encode()))
        .unwrap_or_else(|_| "None".into());
    format!(
        "The relay's host has not let you in yet. Their chat asks them to: call them, and read\n\
         your safety numbers to each other. Yours: {fingerprint}\n\
         If their relay does not run in their chat, send them your invite code instead:\n\
         {code}\n\
         Waiting for them... (Ctrl-C to stop)"
    )
}

async fn chat_until_done(
    screen: Arc<dyn Screen>,
    app: Option<Arc<ChatApp>>,
    connection: Connection,
    store: &Arc<KeyStore>,
    max_file_size: u64,
    hello: Vec<String>,
    notices: Option<Arc<RelayNotices>>,
) {
    let state = Arc::new(ChatState {
        store: store.clone(),
        current: Mutex::new(None),
        requests: notices.as_ref().map(|n| n.requests.clone()),
        linked: match &connection {
            Connection::Relay(_) => None,
            Connection::Direct(mesh) => Some(mesh.watch_linked()),
        },
    });
    let mut shell = ChatShell::new(connection.messenger(), state.clone(), screen.clone(), max_file_size).for_app(app.is_some());
    if let Some(app) = &app {
        app.attach(state);
        app.set_connection("connected");
    }
    for line in hello {
        screen.show(notice(&line));
    }
    if matches!(connection, Connection::Direct(_)) {
        if let Some(text) = without_inbox(store) {
            screen.show(notice(&text));
        }
    }
    shell.greet();
    let noticing = tokio::spawn(tell_what_was_noticed(screen.clone(), store.clone()));
    converse(&screen, &mut shell, &connection).await;
    noticing.abort();
    shell.close().await;
    connection.close().await;
    screen.close().await;
}

/// Show what was noticed: about your files when they were read, and by the
/// watchdog about this computer's devices.
async fn tell_what_was_noticed(screen: Arc<dyn Screen>, store: Arc<KeyStore>) {
    let mut every = tokio::time::interval(Duration::from_secs(1));
    loop {
        every.tick().await;
        let warnings = store.take_warnings().into_iter().map(|warning| format!("WARNING: {warning}"));
        for text in warnings.chain(crate::hardware::take_notices()) {
            screen.show(notice(&text));
        }
    }
}

/// Handle what you type until you leave, or until the connection ends.
async fn converse(screen: &Arc<dyn Screen>, shell: &mut ChatShell, connection: &Connection) {
    loop {
        let line = tokio::select! {
            line = screen.read_line(shell.prompt()) => line,
            _ = connection.closed() => {
                screen.connection_lost().await;
                return;
            }
        };
        match line {
            Some(line) if shell.handle_line(&line).await => {}
            _ => return,
        }
    }
}

// --- the kernel guard ------------------------------------------------------------------

const GUARD_EXPLANATION: &str = "\
Chatty's kernel guard runs inside the operating system's kernel (ring 0), like
the anti-cheat drivers some games load, but as a small eBPF program that the
kernel checks before it runs, so it cannot crash or slow down your computer.

While it is on, the kernel refuses every other program, even one with
administrator rights, that wants to attach a debugger to Chatty or open its
memory, where your keys and messages are while you chat. An administrator who
loads kernel code of their own, or uses the kernel's tracing tools (perf), can
still get past it. Debuggers (gdb, strace) will not work on Chatty; everything
else works as before. It reads no files, watches no other program and sends
nothing anywhere.

It needs administrator rights once, to load: Chatty asks for them with sudo,
so you type your own password. Loading it changes no files, and it is gone at
the next restart or with 'chatty guard remove'.";

const GUARD_COPY_EXPLANATION: &str = "\
Your programs can change the file Chatty runs from, so one of them could put
itself in its place. So Chatty first moves to a folder that only an
administrator can change: to /usr/local/bin/chatty. You start it as before.";

const LOCK_EXPLANATION: &str = "\
Chatty's program is in a folder of yours, where malware running as you could
replace it with a fake that asks for your passphrase. Locked, it moves to a
folder that only an administrator can change. You are asked for administrator
rights now, and again each time you install a new version.

It cannot stop malware from changing your shortcuts, or malware that has
administrator rights itself. 'chatty guard lock --undo' moves Chatty back.";

const GUARD_BOOT_EXPLANATION: &str = "\
With --boot, Chatty also installs a system service (/etc/systemd/system/chatty-guard.service)
that loads the guard at every start-up, until 'chatty guard remove'.";

const BOOT_UNIT: &str = "/etc/systemd/system/chatty-guard.service";

fn cmd_tor(action: &TorAction, store: &Arc<KeyStore>) -> Result<()> {
    match action {
        TorAction::Status => {
            unlock(store, true)?;
            let Some(setting) = store.tor()? else {
                println!(
                    "Tor is off: your relay sees your IP address. Turn it on with 'chatty tor on' (it needs Tor, and offers to get it)."
                );
                return Ok(());
            };
            println!("Tor is on: relays are reached only through Tor at {}.", setting.socks);
            match runtime()?.block_on(tor::probe(setting.socks)) {
                Ok(()) => println!("Tor answers."),
                Err(e) => println!("Tor does not answer right now, so Chatty cannot connect: {e}"),
            }
        }
        TorAction::On { socks } => {
            unlock(store, true)?;
            let setting = TorSetting { socks: *socks };
            if let Err(e) = runtime()?.block_on(tor::probe(*socks)) {
                println!("Note: {e}");
                println!("Chatty will not connect until Tor answers there.");
            }
            if !socks.ip().is_loopback() {
                println!(
                    "Note: {} is another computer. The way from here to it is not protected by Tor: use it only \
                     if it is your own Tor gateway on a network you trust.",
                    socks.ip()
                );
            }
            store.set_tor(Some(setting))?;
            println!("Tor is on: from now on Chatty reaches relays only through Tor at {socks}, never directly.");
            println!("Relays see a Tor exit (or nothing, for a .onion relay), not your IP address.");
            if own_relay(store, &store.home.join("relay")).is_ok_and(|own| own.is_some()) {
                println!(
                    "Your own relay runs on this computer, though: friends still reach it at your address. \
                     To hide that too, run the relay as an onion service."
                );
            }
        }
        TorAction::Off { yes } => {
            unlock(store, true)?;
            if store.tor()?.is_none() {
                println!("Tor is already off.");
                return Ok(());
            }
            if !yes && !confirm("Your relay will then see your IP address. Turn Tor off?")? {
                return fail("nothing changed");
            }
            store.set_tor(None)?;
            println!("Tor is off: Chatty reaches relays directly, and they see your IP address.");
            if store.relay()?.is_some_and(|relay| tor::is_onion(&relay.host)) {
                println!("Your relay is an onion service, which only Tor can reach: turn Tor on again to chat there.");
            }
        }
    }
    Ok(())
}

/// Your inbox's certificate and onion keys, in your Chatty home: apart from `relay/`, a relay you share.
const INBOX_DIR: &str = "inbox";

fn cmd_direct(action: &DirectAction, store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?;
    let on = store.direct()?;
    match action {
        DirectAction::Status => match on {
            None => {
                println!("Relay-free mode is off: you chat through a relay. Turn it on with 'chatty direct on' (it needs Tor, and offers to get it).")
            }
            Some(own) => {
                println!("Relay-free mode is on: you and your friends connect directly, over Tor. Your inbox: {}", describe_relay(&own));
                if let Some(text) = without_inbox(store) {
                    println!("{text}");
                }
            }
        },
        DirectAction::On => {
            match on {
                Some(_) => println!("Relay-free mode is already on."),
                None => {
                    if tor_bundle::find().is_none()
                        && interactive()
                        && confirm("Tor is not installed. Get it from torproject.org, for Chatty only?")?
                    {
                        println!("Getting Tor...");
                        tor_bundle::get(&|_| {}).map_err(CliError::Message)?;
                    }
                    println!("Making your inbox, a Tor onion service (Tor runs for a moment to make its address)...");
                    make_inbox(store)?;
                    println!(
                        "Relay-free mode is on: from now on 'chatty' connects you and your friends directly, over Tor, with no relay."
                    );
                    println!("Nobody in between sees who you write to or when. Friends reach you while your chat is open.");
                }
            }
            if let Some(text) = without_inbox(store) {
                println!("{text}");
            }
            println!(
                "Your new invite code. Send it to every friend, also those who have you already: they add it with 'chatty add <code>'."
            );
            println!("{}", own_invite(store, *identity.public())?.encode());
        }
        DirectAction::Off { yes } => {
            if on.is_none() {
                println!("Relay-free mode is already off.");
                return Ok(());
            }
            if !yes && !confirm("You will chat through a relay again, which sees who you write to and when. Turn relay-free mode off?")? {
                return fail("nothing changed");
            }
            store.set_direct(None)?;
            println!("Relay-free mode is off. Friends who use it cannot reach you now.");
            match store.relay()? {
                Some(relay) => println!("You chat on your relay again: {}", describe_relay(&relay)),
                None => println!("You have no relay saved: add a friend's invite with 'chatty add <code>', or run one with 'chatty host'."),
            }
            println!("Your inbox's keys are kept, so turning it on again gives the same address.");
        }
    }
    Ok(())
}

/// Make your inbox (or find the one you had: its keys are kept) and turn relay-free mode on.
fn make_inbox(store: &KeyStore) -> Result<Relay> {
    harden_process(); // before the inbox's private keys are made
    make_private_dir(&store.home)?;
    let own = make_onion(&store.home.join(INBOX_DIR), DEFAULT_PORT)?;
    store.set_direct(Some(own.clone()))?;
    Ok(own)
}

/// In relay-free mode: the contacts whose inbox you do not know, if any, and what to do.
fn without_inbox(store: &KeyStore) -> Option<String> {
    let snapshot = store.snapshot().ok()?;
    let missing: Vec<&str> = snapshot.contacts.keys().filter(|name| !snapshot.inboxes.contains_key(*name)).map(String::as_str).collect();
    (!missing.is_empty()).then(|| {
        format!(
            "you have no inbox yet for {}: until they run 'chatty direct on' and you add their new invite code, \
             you can only chat if they connect to you",
            missing.join(", ")
        )
    })
}

fn cmd_guard_watch(on: bool, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, true)?;
    store.set_watch(on)?;
    follow_permission(store)?;
    if on {
        println!("From now on Chatty looks at the programs running on this computer for ones that try to read it, while it is open.");
        println!("If it finds one, it wipes its keys from memory and closes. What it sees stays on this computer.");
    } else {
        println!("Chatty no longer looks at the other programs on this computer. It still checks itself for debuggers and changed code.");
    }
    Ok(())
}

fn cmd_guard_devices(on: bool, store: &Arc<KeyStore>) -> Result<()> {
    if on && !crate::hardware::supported() {
        return fail("Chatty cannot see this system's devices; it can on Windows and Linux");
    }
    unlock(store, true)?;
    store.set_devices(on)?;
    follow_permission(store)?;
    if on {
        println!("From now on, while it is open, Chatty looks at the devices connected to this computer.");
        println!(
            "It tells you about a new keyboard. If a device that can read this computer's memory appears, it wipes its keys and closes."
        );
        println!("What it sees stays on this computer. 'chatty guard' shows how well this computer is protected against such devices.");
    } else {
        println!("Chatty no longer looks at the devices connected to this computer.");
    }
    Ok(())
}

fn cmd_guard(action: &GuardAction, store: &Arc<KeyStore>) -> Result<()> {
    match action {
        GuardAction::Status => guard_status(store),
        GuardAction::Install { yes, boot } => guard_install(*yes, *boot, store),
        GuardAction::Watch { state } => cmd_guard_watch(state == "on", store),
        GuardAction::Devices { state } => cmd_guard_devices(state == "on", store),
        GuardAction::Lock { yes, undo: false, .. } => guard_lock(*yes, store),
        GuardAction::Lock { yes, undo: true, as_administrator } => guard_unlock(*yes, *as_administrator, store),
        GuardAction::Remove { yes } => guard_remove(*yes, store),
    }
}

fn guard_status(store: &KeyStore) -> Result<()> {
    await_permission(store);
    harden_process(); // this process is protected like any other Chatty command
    println!("Kernel guard (ring 0): {}", guard::status());
    if let Some(reason) = guard::unsupported_reason() {
        println!("  {reason}");
    }
    if guard::held() {
        println!("  each Chatty holds on to it: removed by someone, it still protects that Chatty until it closes");
    }
    if lockdown::running_locked() {
        println!("Program file: locked, only an administrator can change it");
    } else if let Some(locked) = lockdown::locked() {
        println!("Program file: this is not the locked Chatty, which is {}", locked.display());
    } else {
        println!("Program file: other programs of yours can replace it ('chatty guard lock' stops that)");
    }
    println!("Inside Chatty:");
    if crate::integrity::watching() {
        let debugging = if crate::integrity::allow_debugging() {
            " (debugger, tool, open-memory and code-change checks off: CHATTY_ALLOW_DEBUGGING=1)"
        } else {
            ""
        };
        println!(
            "  tamper watchdog: on, every 2 seconds: debuggers, {} regions of code, injected code, keys{debugging}",
            crate::integrity::code_regions()
        );
        if crate::integrity::watching_others() {
            println!(
                "  known memory tools ({} listed, plus {}): stop Chatty if running anywhere on this computer",
                crate::integrity::KNOWN_TOOLS.len(),
                crate::integrity::EXTRA_TOOLS
            );
            if cfg!(target_os = "linux") {
                println!("  other processes holding Chatty's memory open (/proc/<pid>/mem): stop Chatty");
            } else if cfg!(windows) {
                println!("  other programs holding a handle to Chatty with memory access: stop Chatty");
            }
        } else {
            println!("  other programs on this computer: not looked at ('chatty guard watch on' allows it)");
        }
        if cfg!(target_os = "linux") {
            println!("  Chatty's code in memory: compared with its program and library files on disk");
        } else if cfg!(windows) {
            println!("  injected threads, executable memory no file backs, new DLLs: stop Chatty");
            println!("  code of Chatty and every loaded DLL (system DLLs too): hashed, hooks stop Chatty");
        }
        println!("  on any of these: keys wiped, Chatty exits with status {}", crate::integrity::TAMPER_EXIT);
    } else {
        println!("  tamper watchdog: checks the keys only on this system");
    }
    if crate::locked::guarded() {
        println!("  your identity key, chat keys and contact list key: in guarded memory (guard pages, locked in RAM, unreadable between uses, tamper-checked)");
        if let Some(extra) = crate::locked::extra_protection() {
            println!("  those keys, too: {extra}");
            if let Some(count) = crate::locked::extra_protection_limit() {
                println!(
                    "    but only for {count} keys at a time here, as your system limits how much memory a program may lock \
                     (see 'ulimit -l'); any further ones have only the protections above"
                );
            }
        }
    } else {
        println!("  your identity key: tamper-checked (no page protection on this system)");
    }
    if cfg!(target_os = "linux") {
        println!("  other programs of yours: cannot debug Chatty or read its memory; no core dumps");
    } else if cfg!(windows) {
        println!("  other programs of yours: may not open Chatty's memory or threads; no generated or hook code");
        println!("  DLLs: once Chatty runs, only those signed by Microsoft are loaded");
    } else if cfg!(unix) {
        println!("  core dumps: off");
    }
    if crate::hardware::supported() {
        println!("This computer:");
        println!("  its devices: looked at only if you allow it ('chatty guard devices on')");
        for safeguard in crate::hardware::safeguards() {
            match safeguard.on {
                Some(true) => println!("  {}: on. It {}", safeguard.name, safeguard.why),
                Some(false) => println!("  {}: OFF. When on, it {}. To turn it on: {}", safeguard.name, safeguard.why, safeguard.how),
                None => println!("  {}: this system does not say", safeguard.name),
            }
        }
    }
    #[cfg(target_os = "linux")]
    if is_root() && Path::new(guard::PIN_DIR).exists() {
        match guard::report(Path::new(guard::PIN_DIR)) {
            Ok(report) => {
                println!("Refused by the kernel guard since it loaded: {}", report.denied_total);
                for r in report.recent.iter().rev().take(10) {
                    println!(
                        "  {}s after boot: {} (pid {}) tried to {} on Chatty (pid {})",
                        r.seconds, r.attacker, r.attacker_pid, r.what, r.target_pid
                    );
                }
            }
            Err(e) => println!("(cannot read the guard's record: {e})"),
        }
    }
    Ok(())
}

/// Before anything that ends in administrator rights: close this process to your
/// other programs, as before a passphrase. What it hands over then (the program,
/// its SHA-256, the command) is what you agree to. As root there is no one to
/// close it to: ordinary programs cannot reach it.
///
/// It cannot undo what was done to Chatty before this, as it started: that is
/// like replacing Chatty's file, which only a locked one is safe from.
fn protect_before_administrator(store: &KeyStore) -> Result<()> {
    if is_root() {
        return Ok(());
    }
    await_permission(store);
    #[cfg(target_os = "linux")]
    go_on_in_fresh_memory()?;
    harden_process();
    // Not even with CHATTY_ALLOW_DEBUGGING=1.
    if let Some(pid) = crate::hardening::tracer() {
        return fail(format!("another program (process {pid}) is tracing Chatty, so it does not ask for administrator rights"));
    }
    let mut risks = crate::integrity::startup_risks();
    risks.retain(|risk| !risk.starts_with("/etc/")); // only root can change those, and they are in root's programs too
    ask_about(risks, "Ask for administrator rights anyway?", "stopped: nothing changed")
}

/// Go on in a child process, closed to your other programs from its first
/// moment; this one only waits for it, and exits as it does. A program that
/// opened this one's memory before it was closed can use it still, but the
/// child's memory is another.
///
/// (The child has no watchdog: that needs its memory open to itself. It is
/// there for one question and one command.)
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn go_on_in_fresh_memory() -> Result<()> {
    let cannot = |what: &str| CliError::Message(format!("cannot {what}: {}", std::io::Error::last_os_error()));
    // SAFETY: prctl takes plain integers. Nothing has started a thread yet, so the child of fork
    // is whole, and may do anything.
    let child = unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) != 0 {
            return Err(cannot("close Chatty to other programs"));
        }
        libc::fork()
    };
    match child {
        -1 => Err(cannot("start a process")),
        0 => Ok(()),
        child => {
            let mut status = 0;
            // SAFETY: waits for our own child, and writes its status into an integer of ours.
            while unsafe { libc::waitpid(child, &mut status, 0) } == -1 {
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    return Err(cannot("wait for Chatty"));
                }
            }
            std::process::exit(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) })
        }
    }
}

/// The menu entry and the link in your folders are yours to change: as root,
/// locking stays out of them, as your other programs could lead it elsewhere.
fn refuse_root_in_your_folders(place: &install::Place) -> Result<()> {
    for file in [&place.program, &place.entry] {
        let folder = file.ancestors().skip(1).find(|folder| folder.exists()).unwrap_or(Path::new("/"));
        if is_root() && lockdown::changeable_by_others(folder)?.is_some() {
            return fail("run this as yourself, without sudo: Chatty asks for administrator rights when it needs them");
        }
    }
    Ok(())
}

/// `chatty guard lock`: see `lockdown`.
fn guard_lock(yes: bool, store: &KeyStore) -> Result<()> {
    let target = lockdown::program().ok_or_else(|| CliError::Message("this system does not say where programs go".into()))?;
    if lockdown::running_locked() {
        println!("Chatty is locked: only an administrator can change {}", target.display());
        return Ok(());
    }
    protect_before_administrator(store)?;
    // Read now, before you are asked: what is locked is the Chatty you agree with, whatever is put in its file meanwhile.
    let program = running_program()?;
    let place = install::Place::here().ok_or_else(|| CliError::Message("this system does not say where your programs go".into()))?;
    refuse_root_in_your_folders(&place)?;
    let locked = || lockdown::locked().and_then(|locked| std::fs::read(locked).ok()).is_some_and(|bytes| bytes == program);
    if !locked() {
        if !yes {
            println!("{LOCK_EXPLANATION}\n");
            if !confirm("Lock Chatty's program?")? {
                println!("Nothing changed.");
                return Ok(());
            }
        }
        #[cfg(windows)]
        lockdown::put(&program, &target).map_err(CliError::Message)?;
        #[cfg(not(windows))]
        {
            // The kernel guard knows Chatty by its file, so a new one needs it loaded again.
            let guarded = matches!(guard::status(), guard::Status::Protected | guard::Status::NotThisBinary);
            let mut args = if guarded { vec!["guard", "install", "--yes"] } else { vec!["guard", "lock", "--yes"] };
            if guarded && Path::new(BOOT_UNIT).exists() {
                args.push("--boot");
            }
            run_copy_as_root(&program, &args, true)?;
        }
        if !locked() {
            return fail(format!("{} is not the program you agreed to", target.display()));
        }
    }
    place.lead_to(&target).map_err(CliError::Message)?;
    println!("Close this Chatty and open it again (in a new terminal): that is the locked one, {}", target.display());
    Ok(())
}

/// `chatty guard lock --undo`
fn guard_unlock(yes: bool, as_administrator: bool, store: &KeyStore) -> Result<()> {
    #[cfg(windows)]
    if as_administrator {
        // Chatty runs this itself, from the locked program.
        let target = lockdown::locked().ok_or_else(|| CliError::Message("Chatty is not locked".into()))?;
        return lockdown::remove(&target).map_err(CliError::Message);
    }
    let _ = as_administrator;
    let Some(target) = lockdown::locked() else {
        println!("Chatty is not locked.");
        return Ok(());
    };
    protect_before_administrator(store)?;
    let place = install::Place::here().ok_or_else(|| CliError::Message("this system does not say where your programs go".into()))?;
    refuse_root_in_your_folders(&place)?;
    if Path::new(BOOT_UNIT).exists() || matches!(guard::status(), guard::Status::Protected | guard::Status::NotThisBinary) {
        return fail("the kernel guard needs the locked program: run 'chatty guard remove' first");
    }
    if !yes && !confirm("Move Chatty back into your own folder? Malware running as you could then replace it.")? {
        println!("Nothing changed.");
        return Ok(());
    }
    place.lead_back(&target).map_err(CliError::Message)?;
    #[cfg(windows)]
    lockdown::remove_as_administrator(&target).map_err(CliError::Message)?;
    #[cfg(not(windows))]
    {
        let rm = Path::new("/bin/rm");
        let mut command = if is_root() { std::process::Command::new(rm) } else { ask_for_root(rm, &format!("rm {}", target.display()))? };
        finished(command.arg("-f").arg(&target).status()?)?;
    }
    println!("Chatty is in your own folder again: {}", place.program.display());
    Ok(())
}

fn guard_install(yes: bool, boot: bool, store: &KeyStore) -> Result<()> {
    if let Some(reason) = guard::unsupported_reason() {
        return fail(format!("the kernel guard cannot run here: {reason}"));
    }
    protect_before_administrator(store)?;
    let exe = guard::current_exe().map_err(|e| CliError::Message(e.0))?;
    let movable = lockdown::changeable_by_others(&exe)?.is_some();
    if !yes {
        println!("{GUARD_EXPLANATION}");
        if movable {
            println!("\n{GUARD_COPY_EXPLANATION}");
        }
        if boot {
            println!("\n{GUARD_BOOT_EXPLANATION}");
        }
        println!();
        if !confirm("Load Chatty's kernel guard?")? {
            println!("Nothing changed.");
            return Ok(());
        }
    }
    if !is_root() || movable {
        let mut args = vec!["guard", "install", "--yes"];
        if boot {
            args.push("--boot");
        }
        elevate(&exe, &args, true)?;
        if movable {
            let locked = lockdown::program().unwrap_or_default();
            let moved = install::moved_to(&locked).map_err(CliError::Message)?;
            let how = if moved { "as before, with: chatty".into() } else { format!("with: {}", locked.display()) };
            println!("Chatty is now in {}. Close any Chatty that is open, and start it {how}", locked.display());
        }
        return Ok(());
    }
    guard::install(Path::new(guard::PIN_DIR)).map_err(|e| CliError::Message(e.0))?;
    println!("Kernel guard: {}", guard::status());
    if boot {
        install_boot_service(&exe)?;
        println!("It loads again at every start-up ({BOOT_UNIT}).");
    }
    println!("Chatty programs started from {} are protected from their first instruction.", exe.display());
    Ok(())
}

fn guard_remove(yes: bool, store: &KeyStore) -> Result<()> {
    let installed = Path::new(guard::PIN_DIR).exists() || Path::new(BOOT_UNIT).exists();
    if guard::status() == guard::Status::Off && !installed && is_root() {
        println!("The kernel guard is not loaded.");
        return Ok(());
    }
    protect_before_administrator(store)?;
    if !yes && !confirm("Unload Chatty's kernel guard? Programs with administrator rights could then read Chatty's memory again.")? {
        println!("Nothing changed.");
        return Ok(());
    }
    if !is_root() {
        let exe = guard::current_exe().map_err(|e| CliError::Message(e.0))?;
        return elevate(&exe, &["guard", "remove", "--yes"], false);
    }
    let had_service = remove_boot_service()?;
    let removed = guard::remove(Path::new(guard::PIN_DIR)).map_err(|e| CliError::Message(e.0))?;
    println!(
        "{}",
        match (removed, had_service) {
            (true, true) => "Kernel guard unloaded, and its start-up service removed.",
            (true, false) => "Kernel guard unloaded.",
            (false, true) => "Start-up service removed (the guard was not loaded).",
            (false, false) => "The kernel guard was not loaded.",
        }
    );
    if removed {
        println!("A Chatty that is open now stays protected until it closes.");
    }
    Ok(())
}

fn is_root() -> bool {
    #[cfg(unix)]
    #[allow(unsafe_code)]
    // SAFETY: geteuid cannot fail.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    false
}

/// The program that is running. Its file may hold something else by now: Linux
/// still gives what this process was started from.
fn running_program() -> Result<Vec<u8>> {
    let exe = if cfg!(target_os = "linux") { "/proc/self/exe".into() } else { guard::current_exe().map_err(|e| CliError::Message(e.0))? };
    std::fs::read(exe).map_err(|e| CliError::Message(format!("cannot read Chatty's program: {e}")))
}

/// Run Chatty again with `args` as administrator. One that others can change is
/// not run: malware running as you could put its own there, and wait for you to
/// type your password. A copy is, which stays as the locked program if `keep`.
fn elevate(exe: &Path, args: &[&str], keep: bool) -> Result<()> {
    if lockdown::changeable_by_others(exe)?.is_some() {
        return run_copy_as_root(&running_program()?, args, keep);
    }
    let mut command = ask_for_root(exe, &format!("{} {}", exe.display(), args.join(" ")))?;
    finished(command.args(args).status().map_err(|e| CliError::Message(format!("cannot ask for administrator rights: {e}")))?)
}

/// A command that runs `program` as root. sudo (or pkexec) asks for the
/// password itself: Chatty never sees it. Without them, says to run `instead`.
fn ask_for_root(program: &Path, instead: &str) -> Result<std::process::Command> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut command = if let Some(sudo) = root_tool("sudo", &path) {
        let mut c = std::process::Command::new(sudo);
        // -k: always your password, which sudo then does not remember for your other programs.
        c.args(["-k", "--"]);
        c
    } else if let Some(pkexec) = root_tool("pkexec", &path) {
        std::process::Command::new(pkexec)
    } else {
        return fail(format!("this needs administrator rights: run '{instead}' as an administrator"));
    };
    command.arg(program);
    println!("This needs administrator rights; your system will ask for your password.");
    Ok(command)
}

/// The first `tool` on this PATH that only root can change. Others are passed
/// over: a program of yours could put its own there, to learn your password.
fn root_tool(tool: &str, path: &std::ffi::OsStr) -> Option<PathBuf> {
    let safe = |file: &Path| matches!(lockdown::changeable_by_others(file), Ok(None));
    std::env::split_paths(path)
        .map(|folder| folder.join(tool))
        .find(|file| file.is_absolute() && file.is_file() && safe(file) && file.canonicalize().is_ok_and(|real| safe(&real)))
}

fn finished(status: std::process::ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        fail("not done: administrator rights were refused, or the command failed (see above)")
    }
}

/// Puts the program on its input at $2, owned by root, and runs it with the
/// other arguments; if $2 is empty, runs it and leaves no copy. But only if its
/// SHA-256 is $1, checked on the copy, where nobody but root can change it.
const COPY_AND_RUN: &str = r#"set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
hash=$1 to=$2
shift 2
umask 022
mkdir -p /usr/local/bin
new=$(mktemp /usr/local/bin/.chatty.XXXXXX)
trap 'rm -f "$new"' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
cat > "$new"
if command -v sha256sum >/dev/null; then sum=$(sha256sum < "$new")
elif command -v shasum >/dev/null; then sum=$(shasum -a 256 < "$new")
elif command -v sha256 >/dev/null; then sum=$(sha256 -q < "$new")
else echo "error: this system has no sha256sum, which checks the copy of Chatty" >&2; exit 1; fi
[ "${sum%% *}" = "$hash" ] || { echo "error: the copy of Chatty is not the program you agreed to: thrown away" >&2; exit 1; }
chown 0:0 "$new"
chmod 755 "$new"
if [ -n "$to" ]; then
    [ ! -d "$to" ] || { echo "error: $to is a folder" >&2; exit 1; }
    mv -f "$new" "$to"
    new=$to
    trap - EXIT INT HUP TERM
fi
"$new" "$@""#;

/// Run `program` with `args` as root, from a copy that only root can change. It
/// stays as the locked program if `keep`. The copy is made of these bytes, not
/// of what is in Chatty's file by then, and until root has checked its SHA-256
/// it runs only the system's own tools.
fn run_copy_as_root(program: &[u8], args: &[&str], keep: bool) -> Result<()> {
    let target = lockdown::program().unwrap_or_default();
    // Where others can change the copy too, it is no better than the original.
    let folder = target.ancestors().skip(1).find(|folder| folder.exists()).unwrap_or(Path::new("/"));
    if let Some(path) = lockdown::changeable_by_others(folder)? {
        return fail(format!(
            "{} can be changed by someone other than root, so Chatty is not run as administrator from there. \
             To correct that: sudo chown root:root '{0}' && sudo chmod go-w '{0}'",
            path.display()
        ));
    }
    let cannot = |e: std::io::Error| CliError::Message(format!("cannot copy Chatty: {e}"));
    let hash = hex::encode(crate::crypto::sha256(program));
    let mut command = if is_root() {
        std::process::Command::new("/bin/sh")
    } else {
        ask_for_root(Path::new("/bin/sh"), &format!("chatty {}", args.join(" ")))?
    };
    command.args(["-c", COPY_AND_RUN, "chatty", &hash]).arg(if keep { &*target } else { Path::new("") }).args(args);
    let mut child = command.stdin(std::process::Stdio::piped()).spawn().map_err(cannot)?;
    // An error here means that it ended early, and it says why.
    let _ = child.stdin.take().map(|mut input| input.write_all(program));
    finished(child.wait().map_err(cannot)?)
}

fn install_boot_service(exe: &Path) -> Result<()> {
    let unit = format!(
        "[Unit]\nDescription=Chatty kernel guard: no other program may debug Chatty or open its memory\n\
         Documentation=https://github.com/Symantas/chatty\nDefaultDependencies=no\nAfter=sys-fs-bpf.mount\n\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={} guard install --yes\n\n\
         [Install]\nWantedBy=sysinit.target\n",
        exe.display()
    );
    std::fs::write(BOOT_UNIT, unit).map_err(|e| CliError::Message(format!("cannot write {BOOT_UNIT}: {e}")))?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "chatty-guard.service"])
}

fn remove_boot_service() -> Result<bool> {
    if !Path::new(BOOT_UNIT).exists() {
        return Ok(false);
    }
    let _ = systemctl(&["disable", "chatty-guard.service"]);
    std::fs::remove_file(BOOT_UNIT).map_err(|e| CliError::Message(format!("cannot remove {BOOT_UNIT}: {e}")))?;
    let _ = systemctl(&["daemon-reload"]);
    Ok(true)
}

/// Where the system's own tools are. Not the PATH, which may be yours even as root.
const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin";

fn systemctl(args: &[&str]) -> Result<()> {
    let program = std::env::split_paths(SYSTEM_PATH).map(|folder| folder.join("systemctl")).find(|file| file.is_file());
    let program = program.ok_or_else(|| CliError::Message("this system has no systemctl".into()))?;
    let status = std::process::Command::new(program)
        .env("PATH", SYSTEM_PATH)
        .args(args)
        .status()
        .map_err(|e| CliError::Message(format!("cannot run systemctl: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        fail(format!("systemctl {} failed", args.join(" ")))
    }
}

// --- argument parsing -----------------------------------------------------------------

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
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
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
enum TorAction {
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
enum DirectAction {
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
enum GuardAction {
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
struct RelayArgs {
    /// The relay's name, e.g. relay.example.org
    #[arg(value_parser = relay_name)]
    host: Option<String>,
    #[arg(long, value_parser = port_number, default_value_t = DEFAULT_PORT)]
    port: u16,
    /// SHA-256 of the relay's own certificate, as 'chatty serve' prints it (without: the certificate must be signed by a certificate authority)
    #[arg(long, value_parser = fingerprint_arg)]
    fingerprint: Option<[u8; 32]>,
}

#[derive(Subcommand, Debug)]
enum GroupAction {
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
struct ServeArgs {
    /// The address friends use to connect, e.g. relay.example.org (default: your relay on this computer, found and set up by itself)
    #[arg(long, value_parser = relay_name)]
    name: Option<String>,
    #[arg(long, default_value = "0.0.0.0")]
    host: String,
    /// Default: your relay's, or 7878
    #[arg(long, value_parser = listen_port)]
    port: Option<u16>,
    /// JSON allowlist {username: public key} (default: you and your contacts)
    #[arg(long)]
    members: Option<PathBuf>,
    /// Where the relay's own certificate is kept (default: relay/ in your Chatty home)
    #[arg(long)]
    dir: Option<PathBuf>,
    /// Use this TLS certificate (PEM) instead of the relay's own
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// TLS private key (PEM) of --tls-cert
    #[arg(long)]
    tls_key: Option<PathBuf>,
    /// Set your relay up as a Tor onion service (if it is not one yet): see 'chatty host --onion'
    #[arg(long)]
    onion: bool,
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Args, Debug, Clone)]
struct ChatArgs {
    /// A relay other than your saved one
    #[arg(value_parser = relay_name)]
    host: Option<String>,
    #[arg(long, value_parser = port_number)]
    port: Option<u16>,
    /// The relay's certificate fingerprint, as 'chatty serve' prints it (without: a certificate authority must vouch for its certificate)
    #[arg(long, value_parser = fingerprint_arg)]
    fingerprint: Option<[u8; 32]>,
    /// The largest file you send or accept, in MB
    #[arg(long, value_name = "MB", value_parser = megabytes, default_value_t = MAX_FILE_SIZE >> 20)]
    max_file_size: u64,
    /// A plain prompt instead of the full-screen app (e.g. for screen readers)
    #[arg(long)]
    simple: bool,
}

impl Default for ChatArgs {
    fn default() -> Self {
        ChatArgs { host: None, port: None, fingerprint: None, max_file_size: MAX_FILE_SIZE >> 20, simple: false }
    }
}

/// Run `chatty` with `argv` (without the program's name); returns the exit status.
pub fn main(argv: Vec<String>) -> i32 {
    let mut argv = argv;
    if matches!(argv.first().map(String::as_str), Some("help" | "/help")) {
        // how people ask, as in the chat: same as --help
        argv.remove(0);
        argv.push("--help".into());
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
    let store = Arc::new(KeyStore::new(cli.home.clone().unwrap_or_else(default_home)));
    let opened = cli.command.is_none();
    let command = cli.command.unwrap_or_else(|| if store.exists() { Command::Chat(ChatArgs::default()) } else { Command::Setup });
    let result = match &command {
        Command::Setup => cmd_setup(&store),
        Command::Invite => cmd_invite(&store),
        Command::Add { yes, code } => cmd_add(code, *yes, &store),
        Command::Relay(args) => cmd_relay(args, &store),
        Command::RemoveContact { name } => cmd_remove_contact(name, &store),
        Command::Contacts => cmd_contacts(&store),
        Command::Reanchor => cmd_reanchor(&store),
        Command::Group { action } => cmd_group(action, &store),
        Command::Host { port, onion } => cmd_host(*port, *onion, &store),
        Command::Serve(args) => cmd_serve(args, &store),
        Command::Chat(args) => cmd_chat(args, &store, None),
        Command::Tor { action } => cmd_tor(action.as_ref().unwrap_or(&TorAction::Status), &store),
        Command::Direct { action } => cmd_direct(action.as_ref().unwrap_or(&DirectAction::Status), &store),
        Command::Guard { action } => cmd_guard(action.as_ref().unwrap_or(&GuardAction::Status), &store),
    };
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

#[cfg(test)]
mod tests;
