// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty --profile` and `chatty profile`: separate identities, kept apart (see `crate::profiles`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::bridges;
use crate::keystore::{make_private_dir, write_private, KeyStore};
use crate::profiles::{self, name_of, Open};

use super::*;

/// The home of the profile called `name`, which must be there: a mistyped name makes no new one.
pub(super) fn profile_home(home: &Path, name: &str) -> Result<PathBuf> {
    if name == profiles::DEFAULT {
        return Ok(profiles::base(home).to_owned());
    }
    let path = profiles::path(profiles::base(home), name).map_err(CliError::Message)?;
    match std::fs::symlink_metadata(&path) {
        Ok(found) if found.is_dir() => Ok(path),
        _ => fail(format!("you have no profile '{name}'. To make it: chatty profile create {name}")),
    }
}

/// Make room for a new profile: setup goes on in the folder returned.
pub(super) fn create_profile(home: &Path, name: &str) -> Result<PathBuf> {
    let path = profiles::path(profiles::base(home), name).map_err(CliError::Message)?;
    if KeyStore::new(&path).exists() {
        return fail(format!("you have a profile '{name}' already. To open it: chatty --profile {name}"));
    }
    make_private_dir(profiles::base(home))?;
    make_private_dir(path.parent().expect("in the folder of all profiles"))?;
    make_private_dir(&path)?;
    println!("Making your profile '{name}', with a key, passphrase, contacts and address of its own.");
    println!("To open it from now on: chatty --profile {name}   (every other command takes --profile too)\n");
    Ok(path)
}

pub(super) fn cmd_profiles(store: &KeyStore) -> Result<()> {
    let base = profiles::base(&store.home);
    let mut homes = vec![base.to_owned()];
    homes.extend(profiles::profile_homes(base)?);
    for home in homes {
        let state = if KeyStore::new(&home).exists() { "" } else { "  (not set up yet)" };
        println!("  {}{state}", name_of(&home));
    }
    println!("To open one: chatty --profile NAME. To make another: chatty profile create NAME");
    Ok(())
}

/// Two profiles with the same key, address or certificate are one person to everybody: go no further.
pub(super) fn keep_apart(command: &Command, store: &KeyStore) -> Result<()> {
    if !matches!(command, Command::Chat(_) | Command::Direct { .. } | Command::Invite) {
        return Ok(());
    }
    match profiles::shared_with(&store.home)? {
        None => Ok(()),
        Some((other, what)) => fail(format!(
            "this profile has the same {what} as your profile '{other}', as a copied folder does: friends would see that both are you. \
             Nothing was started. Remove the copy ({}, if that is it), and make a new profile instead: chatty profile create NAME",
            store.home.display()
        )),
    }
}

/// Before a new identity is made beside others: the usernames it must not have. They are in
/// encrypted lists, so each of those is unlocked for a moment. Bridges you use there are used here too.
pub(super) fn meet_others(store: &KeyStore) -> Result<Vec<String>> {
    let others = profiles::others(&store.home)?;
    let mut taken = Vec::new();
    let plain = profiles::base(&store.home).join(bridges::FILE);
    let mut known = std::fs::read(&plain).ok(); // (what is wrong with it is said when Tor is to start)
    if !others.is_empty() {
        println!("So that nobody can connect this profile with your others, it needs another username than they have.");
        println!("Their names are encrypted: give the passphrase of each, or press Enter to see to it yourself.\n");
    }
    for home in others {
        let (other, name) = (KeyStore::new(&home), name_of(&home));
        await_permission(&other);
        println!("Your profile '{name}':");
        loop {
            let typed = ask_passphrase()?;
            if typed.text.is_empty() {
                println!(
                    "Not checked. Take another username than in '{name}'. If '{name}' reaches Tor through bridges, this profile does not"
                );
                println!("know them: stop now (Ctrl-C) and put them in {} first.\n", store.home.join(bridges::FILE).display());
                break;
            }
            match typed.open(&other, |passphrase| other.unlock(passphrase)) {
                Ok(_) => {
                    other.drop_private_key();
                    taken.push(other.username()?);
                    known = other.bridges()?.map(String::into_bytes).or(known);
                    println!();
                    break;
                }
                Err(e) if interactive() => println!("{e}. Try again."),
                Err(e) => return Err(e.into()),
            }
        }
    }
    let here = store.home.join(bridges::FILE);
    if let Some(known) = known.filter(|_| here != plain && std::fs::symlink_metadata(&here).is_err()) {
        make_private_dir(&store.home)?;
        write_private(&here, &known)?;
        println!("This profile reaches Tor through the same bridges as your other one. To change that: chatty bridges\n");
    }
    Ok(taken)
}

/// What to say of a username that another profile has.
pub(super) fn refuse_taken(name: &str, taken: &[String]) -> std::result::Result<(), String> {
    if taken.iter().any(|other| other == name) {
        return Err(format!("Another profile of yours is called {name}: with the same name, friends could connect them. Take another"));
    }
    Ok(())
}

/// The profiles that are online beside the one of `store`, and why that matters.
pub(super) fn company(store: &KeyStore) -> Result<Option<String>> {
    let open = profiles::open_beside(&store.home)?;
    Ok((!open.is_empty()).then(|| {
        format!(
            "your profile '{}' is online too. Whoever has the invite codes of both can see them come and go together, and guess that both are you",
            open.join("', '")
        )
    }))
}

/// Tell your other profiles that this one is online, and ask first if one of them is.
pub(super) fn go_online_beside(store: &Arc<KeyStore>) -> Result<Open> {
    let open = Open::tell(&store.home)?; // before looking: of two that start at once, one sees the other
    if let Some(why) = company(store)? {
        if !interactive() {
            return fail(format!("{why}. Close it first, or add --offline"));
        }
        println!("Note: {why}.");
        if !confirm("Go online with this one as well?")? {
            return fail("not started. Close the other one first, or appear offline: --offline");
        }
    }
    Ok(open)
}
