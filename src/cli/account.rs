// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Unlocking your identity, and what is checked and said on the way.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::crypto::{Identity, PublicIdentity};
use crate::keystore::KeyStore;

use super::*;

/// Ask for the passphrase; needed before anything in the store is trusted.
///
/// `quiet` skips the rollback warning, for everyday commands that change or
/// list a little: setup and the commands that show your contact list,
/// identity or chat say it, and that is enough to stay informed.
pub(super) fn unlock(store: &KeyStore, quiet: bool) -> Result<Arc<Identity>> {
    if !store.exists() {
        // say so before asking for a passphrase that cannot unlock anything
        return Err(not_set_up(store));
    }
    await_permission(store);
    let identity = ask_passphrase()?.open(store, |passphrase| store.unlock(passphrase));
    say_warnings(store);
    let identity = identity?;
    follow_permission(store)?;
    for notice in crate::integrity::take_notices() {
        eprintln!("warning: {notice}");
    }
    if !quiet {
        warn_if_unanchored(store);
    } else if !store.rollback_protected() {
        // Short, but never silent: these commands change who you trust.
        eprintln!("warning: rollback protection is off ({})", no_keyring(store));
    }
    Ok(identity)
}

/// Why there is nothing to unlock: nobody set up here, or only the key is missing.
pub(super) fn not_set_up(store: &KeyStore) -> CliError {
    match store.can_create() {
        Ok(()) => CliError::Message(format!("no Chatty identity in {}; run 'chatty setup' first", store.home.display())),
        Err(e) => e.into(),
    }
}

/// What was found wrong with your files on the way, such as a key file others could read.
pub(super) fn say_warnings(store: &KeyStore) {
    store.take_warnings().iter().for_each(|warning| eprintln!("warning: {warning}"));
}

/// In your Chatty home while you do not let Chatty look at other programs: the
/// signed setting can only be read once the store is unlocked, and nothing may
/// be looked at before. It only ever puts the checks off until then, and as any
/// program could have put it there, you are asked before you type your passphrase.
pub(super) const NOT_WATCHING: &str = "not-watching";

pub(super) fn await_permission(store: &KeyStore) {
    if store.home.join(NOT_WATCHING).exists() {
        crate::integrity::watch_others(false);
        BY_NOTE.store(true, Ordering::SeqCst);
    }
}

/// Whether you were told of an attack, in this process.
static TOLD: AtomicBool = AtomicBool::new(false);

/// You were told in Chatty's own window, and went on.
static TOLD_IN_WINDOW: AtomicBool = AtomicBool::new(false);

pub(super) fn told_in_window() {
    TOLD_IN_WINDOW.store(true, Ordering::SeqCst);
}

/// What an earlier Chatty found, if it stopped itself and you were not told yet.
pub(super) fn attack_to_tell() -> Option<String> {
    crate::integrity::attack_note_here().filter(|_| !TOLD.swap(true, Ordering::SeqCst))
}

/// Before your passphrase: what an earlier Chatty found, if it stopped itself. `page`: what follows covers the terminal.
pub(super) fn tell_of_attack(page: bool) {
    let Some(note) = attack_to_tell() else { return };
    eprintln!("\nWARNING: {note}\n");
    if page {
        let _ = ask("Press Enter to go on.");
    }
}

/// You were told, and opened your keys all the same: it is not said again. (A script doesn't tell you: then it is.)
fn forget_attack(store: &KeyStore) {
    if TOLD_IN_WINDOW.load(Ordering::SeqCst) || TOLD.load(Ordering::SeqCst) && interactive() {
        crate::integrity::forget_attack_note(&store.home);
    }
}

/// You just said that Chatty may look, so the file that says it may not is out of date.
pub(super) fn look_from_now_on(store: &KeyStore) {
    let _ = std::fs::remove_file(store.home.join(NOT_WATCHING));
}

/// Only that file says not to look at other programs, so far.
static BY_NOTE: AtomicBool = AtomicBool::new(false);

/// Look for spy tools or not, as the folder of `store` says so far, whatever held before.
pub(super) fn look_as_noted(store: &KeyStore) {
    crate::integrity::watch_others(true);
    BY_NOTE.store(false, Ordering::SeqCst);
    await_permission(store);
}

/// If that file has kept Chatty from looking: what has it look, whatever the file says. An error: a tool that runs, and
/// then it is as before.
pub(super) fn looks_first() -> Option<own::Looks> {
    off_by_note().then(|| Arc::new(look_now) as own::Looks)
}

/// For tests of what that file does: whether Chatty looks holds for the whole process.
#[cfg(test)]
pub(super) static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn look_now() -> std::result::Result<(), String> {
    crate::integrity::watch_others(true);
    if let Some(found) = crate::integrity::tools_running() {
        crate::integrity::watch_others(false);
        return Err(format!("{found}. Close it, then look again."));
    }
    BY_NOTE.store(false, Ordering::SeqCst); // (your signed store says what holds once it is open)
    Ok(())
}

/// Whether only that file has kept Chatty from looking so far.
pub(super) fn off_by_note() -> bool {
    BY_NOTE.load(Ordering::SeqCst)
}

/// Before your passphrase: whether it is really you who does not want Chatty to look for spy tools.
pub(super) fn ask_about_note() -> Result<()> {
    if !BY_NOTE.swap(false, Ordering::SeqCst) {
        return Ok(());
    }
    eprintln!("Warning: Chatty has not looked for spy tools yet, as a file in your Chatty folder ({NOT_WATCHING}) says that you don't want it to.");
    eprintln!("If you never chose that, another program put it there, to read your passphrase: say no, and delete the file.");
    eprintln!("To have Chatty look, and not be asked: chatty guard watch on");
    if confirm("Go on without looking?")? {
        Ok(())
    } else {
        fail("stopped: your keys stay locked")
    }
}

/// Look at other programs for spy tools, and at devices, or do not, as your (unlocked) store says.
pub(super) fn follow_permission(store: &KeyStore) -> Result<()> {
    crate::integrity::leave_note_in(&store.home); // (also if it was only made now)
    forget_attack(store);
    follow_answer(store)?;
    let watch = store.watch()?;
    let note = store.home.join(NOT_WATCHING);
    if watch {
        let _ = std::fs::remove_file(&note);
    } else if !note.exists() {
        crate::keystore::write_private(&note, b"Chatty may not look at other programs (chatty guard watch on changes it).\n")?;
    }
    crate::integrity::watch_others(watch);
    crate::bridges::follow(store);
    crate::integrity::erase_on_debugger(store.erase()?.then(|| store.home.clone()));
    remember_what_is_here(store)?;
    let devices = store.devices()?;
    crate::hardware::watch(devices);
    if (watch || devices) && crate::integrity::watching() {
        crate::integrity::check_and_respond();
    }
    Ok(())
}

/// Write down, signed, what this Chatty has here: so that it is noticed when it is gone.
fn remember_what_is_here(store: &KeyStore) -> Result<()> {
    let known = store.protection()?;
    crate::tor_bundle::expect_own(known.own_tor);
    if store.rollback_protected() && !known.keyring {
        store.change_protection(|chosen| chosen.keyring = true)?;
    }
    Ok(())
}

/// Once Chatty's own Tor ran: no other one takes its place unseen from then on.
pub(super) fn remember_own_tor(store: &KeyStore) {
    if crate::tor_bundle::used().is_some_and(|tor| tor.own) && store.protection().is_ok_and(|known| !known.own_tor) {
        let _ = store.change_protection(|chosen| chosen.own_tor = true); // (next time, then)
        crate::tor_bundle::expect_own(true);
    }
}

pub(super) fn warn_if_unanchored(store: &KeyStore) {
    if let Some(warning) = unanchored(store) {
        eprintln!("{warning}");
    }
}

pub(super) fn unanchored(store: &KeyStore) -> Option<String> {
    (!store.rollback_protected()).then(|| {
        format!(
            "warning: rollback protection is off ({}). An old copy of store.json put back into {} \
             would not be noticed, and your passphrase alone protects your key. It turns on by itself where one runs (on Linux: GNOME Keyring or KWallet, as on most desktops).",
            no_keyring(store),
            store.home.display()
        )
    })
}

/// Why no keyring is used.
pub(super) fn no_keyring(store: &KeyStore) -> &'static str {
    crate::layers::no_keyring(store.protection().is_ok_and(|known| known.keyring))
}

pub(super) fn confirm_safety_number(name: &str, key: &PublicIdentity, yes: bool) -> Result<()> {
    println!("safety number of {name}: {}", key.fingerprint());
    if !yes && !confirm(&format!("Have you compared this safety number with {name} in person or on a call?"))? {
        return fail("contact not added");
    }
    Ok(())
}

pub(super) fn cmd_reanchor(store: &Arc<KeyStore>) -> Result<()> {
    if !store.exists() {
        return Err(not_set_up(store));
    }
    println!("This makes Chatty trust the store.json now in {} as your newest", store.home.display());
    println!("contact list, for example after you restored it from a backup yourself.");
    println!("You see what that changes, and are asked, before anything is done.");
    // Asked while the list is open but not trusted yet; a prompt that ends (Ctrl-C) is a no.
    let ended = Mutex::new(None);
    let trusted = ask_passphrase()?.open(store, |passphrase| {
        store.reanchor_if(passphrase, |restored| {
            println!("\n{restored}\n");
            println!("If you did not restore it, someone may have put back an old copy: say no.");
            confirm("Trust the contacts, groups and settings in this file?").unwrap_or_else(|e| {
                *ended.lock().unwrap() = Some(e);
                false
            })
        })
    });
    say_warnings(store);
    if let Some(e) = ended.into_inner().unwrap() {
        return Err(e);
    }
    trusted?;
    warn_if_unanchored(store);
    let contacts: Vec<String> = store.contacts()?.into_keys().collect();
    let contacts = if contacts.is_empty() { "none".to_owned() } else { contacts.join(", ") };
    println!("store.json is trusted again. Contacts: {contacts}. Check them with: chatty contacts");
    Ok(())
}
