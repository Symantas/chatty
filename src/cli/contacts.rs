// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The commands for your contacts, groups and invite codes.

use std::sync::Arc;

use crate::invite::Invite;
use crate::keystore::{KeyStore, KeyStoreError};

use super::*;

pub(super) fn cmd_invite(store: &Arc<KeyStore>) -> Result<()> {
    let identity = unlock(store, false)?;
    println!("{}", store.invite()?.encode());
    println!(
        "Send this line to your friends: they add you with 'chatty add <code>'. It is not secret. Add their code too: you find \
         each other only once both have. Then compare your safety number, {}, on a call or in person.",
        identity.public().fingerprint()
    );
    Ok(())
}

pub(super) fn cmd_add(code: &str, yes: bool, store: &Arc<KeyStore>) -> Result<()> {
    let invite = Invite::decode(code)?;
    confirm_safety_number(&invite.username, &invite.key, yes)?;
    unlock(store, true)?;
    add_invited(store, &invite, !yes)
}

/// Add a verified invite's contact, and how you find each other.
pub(super) fn add_invited(store: &KeyStore, invite: &Invite, ask_first: bool) -> Result<()> {
    store.add_contact(&invite.username, invite.key)?;
    println!("Added {}.", invite.username);
    save_address(store, invite, ask_first)
}

/// Whether `invite` gives a contact another address than the one you have for them, or
/// another key to find yours with. (One that you had no key for has none to lose.)
pub(super) fn replaces(store: &KeyStore, invite: &Invite) -> std::result::Result<bool, KeyStoreError> {
    let snapshot = store.snapshot()?;
    let other_inbox = snapshot.inboxes.get(&invite.username).is_some_and(|inbox| *inbox != invite.inbox);
    let other_key = snapshot.clients.get(&invite.username).is_some_and(|client| *client != invite.client);
    Ok(other_inbox || other_key)
}

/// Save a contact's address, and the key they find yours with, asking before replacing others.
///
/// The code is signed with the key you know, so only an older code of theirs could be wrong.
pub(super) fn save_address(store: &KeyStore, invite: &Invite, ask_first: bool) -> Result<()> {
    let (name, address) = (&invite.username, describe_relay(&invite.inbox));
    if replaces(store, invite)? {
        println!("{name} has a new address: {address}.");
        println!("If {name} has not set up Chatty again, this may be an old code of theirs: say no.");
        if !(ask_first && confirm(&format!("Replace the address you had for {name}?"))?) {
            println!("Kept the address you had for {name}. To take the new one, add their invite code again: chatty add <code>");
            return Ok(());
        }
    }
    store.set_address(name, invite.inbox.clone(), invite.client)?;
    println!("Saved {name}'s address: {address}.");
    if store.direct()?.is_none() {
        println!("Next, make your own address, and send {name} your code: chatty direct on");
    } else {
        println!("{name} needs your code too, if they do not have it yet (chatty invite): you find each other only once both have added the other.");
    }
    Ok(())
}

pub(super) fn cmd_remove_contact(name: &str, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, false)?;
    store.remove_contact(name)?;
    println!("Removed {name}. They can no longer find your address. What they may still see for some hours: docs/connecting.md");
    Ok(())
}

pub(super) fn cmd_contacts(store: &Arc<KeyStore>) -> Result<()> {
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

pub(super) fn cmd_group(action: &Option<GroupAction>, store: &Arc<KeyStore>) -> Result<()> {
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
