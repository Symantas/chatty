// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Unlocking your identity, and what is checked and said on the way.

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
        eprintln!("warning: rollback protection is off (no OS keyring found)");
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
/// be looked at before. It only ever puts the checks off until then.
pub(super) const NOT_WATCHING: &str = "not-watching";

pub(super) fn await_permission(store: &KeyStore) {
    if store.home.join(NOT_WATCHING).exists() {
        crate::integrity::watch_others(false);
    }
}

/// Look at other programs for spy tools, and at devices, or do not, as your (unlocked) store says.
pub(super) fn follow_permission(store: &KeyStore) -> Result<()> {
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
    let devices = store.devices()?;
    crate::hardware::watch(devices);
    if (watch || devices) && crate::integrity::watching() {
        crate::integrity::check_and_respond();
    }
    Ok(())
}

pub(super) fn warn_if_unanchored(store: &KeyStore) {
    if let Some(warning) = unanchored(store) {
        eprintln!("{warning}");
    }
}

pub(super) fn unanchored(store: &KeyStore) -> Option<String> {
    (!store.rollback_protected()).then(|| {
        format!(
            "warning: rollback protection is off (no OS keyring found). An old copy of store.json put back into {} \
             would not be noticed, and your passphrase alone protects your key. It turns on by itself where one runs (on Linux: GNOME Keyring or KWallet, as on most desktops).",
            store.home.display()
        )
    })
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
